"""Systemic immunization: turn a contained incident into reusable defences.

Outputs (all TEXT, for review before deployment):
  * Sigma-style behavioural rules (YAML)
  * Suricata-style network rules
  * an IOC feed (JSON)
Also feeds learned IOCs back into the live detection context so every sector
benefits immediately ("immune memory").
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from .config import is_internal
from .detection import Context
from .models import Incident

# Generic, vendor-neutral behavioural rules (Sigma-style). Thresholds mirror the live detectors.
_RULES = {'WIPER': [{'title': 'Recovery inhibition command burst',
                     'id': 'cd-wiper-001',
                     'logsource': {'category': 'process_creation', 'product': 'windows'},
                     'detection': {'selection': {'CommandLine|contains': ['delete shadows',
                                                                          'delete catalog',
                                                                          'recoveryenabled no']},
                                   'condition': 'selection'},
                     'level': 'high',
                     'tags': ['attack.impact', 'attack.t1490']},
                    {'title': 'Mass high-entropy file writes with prior recovery inhibition',
                     'id': 'cd-wiper-002',
                     'logsource': {'category': 'file_event', 'product': 'windows'},
                     'detection': {'selection': {'files_modified_per_s|gte': 100, 'avg_entropy|gte': 6.5},
                                   'condition': 'selection'},
                     'level': 'critical',
                     'tags': ['attack.impact', 'attack.t1485']},
                    {'title': 'Raw write to physical drive sector 0',
                     'id': 'cd-wiper-003',
                     'logsource': {'category': 'raw_access_thread', 'product': 'windows'},
                     'detection': {'selection': {'Device|contains': 'PhysicalDrive', 'Offset': 0},
                                   'condition': 'selection'},
                     'level': 'critical',
                     'tags': ['attack.impact', 'attack.t1561.002']}],
          'APT_LATERAL': [{'title': 'Office application spawning script interpreter',
                           'id': 'cd-apt-001',
                           'logsource': {'category': 'process_creation', 'product': 'windows'},
                           'detection': {'selection': {'ParentImage|endswith': ['\\winword.exe',
                                                                                '\\excel.exe',
                                                                                '\\outlook.exe'],
                                                       'Image|endswith': ['\\powershell.exe',
                                                                          '\\cmd.exe',
                                                                          '\\mshta.exe']},
                                         'condition': 'selection'},
                           'level': 'high',
                           'tags': ['attack.execution', 'attack.t1204.002', 'attack.t1059.001']},
                          {'title': 'Regular-interval outbound beacon (low coefficient of variation)',
                           'id': 'cd-apt-002',
                           'logsource': {'category': 'network_connection'},
                           'detection': {'selection': {'interval_cv|lt': 0.15, 'min_connections': 9},
                                         'condition': 'selection'},
                           'level': 'high',
                           'tags': ['attack.command_and_control', 'attack.t1071.001']},
                          {'title': 'First-seen NTLM logon between internal hosts',
                           'id': 'cd-apt-003',
                           'logsource': {'category': 'authentication'},
                           'detection': {'selection': {'AuthPackage': 'NTLM', 'pair_first_seen': True},
                                         'condition': 'selection'},
                           'level': 'medium',
                           'tags': ['attack.lateral_movement', 'attack.t1550.002']}],
          'ICS_INTRUSION': [{'title': 'Modbus write burst to protected coils',
                             'id': 'cd-ics-001',
                             'logsource': {'category': 'ics_modbus'},
                             'detection': {'selection': {'function_code': [5, 15],
                                                         'address|lte': 15,
                                                         'count_10s|gte': 4},
                                           'condition': 'selection'},
                             'level': 'critical',
                             'tags': ['attack.impair_process_control', 'attack.t0855', 'attack.t0831']},
                            {'title': 'Modbus program download from non-engineering context',
                             'id': 'cd-ics-002',
                             'logsource': {'category': 'ics_modbus'},
                             'detection': {'selection': {'function_code': 90}, 'condition': 'selection'},
                             'level': 'critical',
                             'tags': ['attack.t0843']}],
          'DDOS': [{'title': 'Request rate > 6 sigma above EWMA baseline with SYN ratio rise',
                    'id': 'cd-ddos-001',
                    'logsource': {'category': 'flow_aggregate'},
                    'detection': {'selection': {'rps_zscore|gt': 6, 'rps_ratio|gt': 3}, 'condition': 'selection'},
                    'level': 'high',
                    'tags': ['attack.impact', 'attack.t1498']}]}


def _yaml(obj: Any, indent: int = 0) -> str:
    """Tiny deterministic YAML emitter (no PyYAML dependency, Windows-safe)."""
    pad = "  " * indent
    lines = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                if isinstance(v, list) and all(not isinstance(x, (dict, list)) for x in v):
                    lines.append(f"{pad!s}{k!s}: [{', '.join(_scalar(x) for x in v)!s}]")
                else:
                    lines.append(f"{pad!s}{k!s}:")
                    lines.append(_yaml(v, indent + 1))
            else:
                lines.append(f"{pad!s}{k!s}: {_scalar(v)!s}")
    elif isinstance(obj, list):
        for x in obj:
            if isinstance(x, dict):
                inner = _yaml(x, indent + 1).split("\n")
                lines.append(f"{pad!s}- {inner[0].strip()!s}")
                lines.extend(inner[1:])
            else:
                lines.append(f"{pad!s}- {_scalar(x)!s}")
    return "\n".join(lines)


def _scalar(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v)
    if any(c in s for c in ':#{}[],&*?|<>=!%@\\"\'') or s == "":
        return "'%s'" % s.replace("'", "''")
    return s


def build_rules(threat_class: str) -> str:
    return "\n---\n".join(_yaml(r) for r in _RULES.get(threat_class, []))


def suricata_rules(inc: Incident, sid_base: int = 9100000) -> List[str]:
    out = []
    for i, ip in enumerate(x for x in inc.iocs.get("ips", []) if not is_internal(x)):
        out.append('alert ip $HOME_NET any -> %s any (msg:"CYBERDOME known-bad infrastructure from %s"; '
                   'classtype:trojan-activity; sid:%d; rev:1;)' % (ip, inc.id, sid_base + i))
    if inc.threat_class == "ICS_INTRUSION":
        out.append('alert tcp any any -> $PLC_NET 502 (msg:"CYBERDOME Modbus program download fc90"; '
                   'content:"|5A|"; offset:7; depth:1; classtype:attempted-admin; sid:%d; rev:1;)' % (sid_base + 90))
    return out


def immunize(inc: Incident, ctx: Context, ts: float) -> Dict[str, Any]:
    new_ips = [ip for ip in inc.iocs.get("ips", []) if not is_internal(ip)]
    fresh = [ip for ip in new_ips if ip not in ctx.known_ips]
    ctx.known_ips.update(new_ips)
    return {
        "incident": inc.id,
        "ts": round(ts, 1),
        "threat_class": inc.threat_class,
        "sigma_rules": build_rules(inc.threat_class),
        "suricata_rules": suricata_rules(inc),
        "ioc_feed": {k: v for k, v in inc.iocs.items() if k in ("ips", "domains", "fingerprints", "prefixes")},
        "fresh_ips_distributed": fresh,
        "heuristics": [r["title"] for r in _RULES.get(inc.threat_class, [])],
    }


def render_ioc_feed(imm: List[Dict[str, Any]]) -> str:
    feed = {}
    for i in imm:
        for k, v in i["ioc_feed"].items():
            cur = feed.setdefault(k, [])
            cur.extend(x for x in v if x not in cur)
    return json.dumps(feed, indent=2, sort_keys=True)
