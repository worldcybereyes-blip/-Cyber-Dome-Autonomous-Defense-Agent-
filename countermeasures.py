"""Active countermeasures, HITL gate and the simulated enforcement plane.

SAFETY MODEL
- Artifacts (iptables, netsh, PowerShell, WAF, BGP) are generated as TEXT for
  review. Nothing in this package executes them.
- `SimulatedNetwork` is an in-memory model; "applying" an action only mutates it.
- Any action whose disruption is "high", or that would take a life-critical
  asset offline, is NEVER executed autonomously; it is held for HITL approval.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Dict, List, Optional, Set

from .config import (ACTION_PUSH_S, AUTONOMY_CONFIDENCE, DETECT_TO_DECISION_S, HUMAN_APPROVAL_S,
                     MODBUS_PROGRAM_FC, MODBUS_WRITE_FC, PROTECTED_PRINCIPALS, is_internal)
from .models import Action, Incident
from .topology import Topology

_DISRUPTION_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3}


# ------------------------------------------------------------- artifacts ---
def _safe_ip(ip: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return None


def _safe_net(net: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_network(net, strict=False))
    except ValueError:
        return None


def block_ip_artifacts(ip: str, label: str) -> Dict[str, str]:
    ip = _safe_ip(ip) or "INVALID"
    return {
        "windows_powershell": ("New-NetFirewallRule -DisplayName 'CYBERDOME %s' -Direction Outbound "
                               "-RemoteAddress %s -Action Block -Profile Any" % (label, ip)),
        "windows_netsh": ("netsh advfirewall firewall add rule name=\"CYBERDOME %s\" dir=out "
                          "action=block remoteip=%s" % (label, ip)),
        "linux_nftables": "nft add rule inet filter output ip daddr %s drop comment \"CYBERDOME %s\"" % (ip, label),
    }


def isolate_host_artifacts(ip: str, host: str, keep: List[str]) -> Dict[str, str]:
    keep_s = ",".join(k for k in keep if _safe_ip(k)) or "10.0.0.1"
    return {
        "windows_powershell": (
            "# Quarantine %s: block everything except the management/EDR channel\n"
            "Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Block -DefaultInboundAction Block\n"
            "New-NetFirewallRule -DisplayName 'CYBERDOME MGMT %s' -Direction Outbound -RemoteAddress %s -Action Allow"
            % (host, host, keep_s)),
        "linux_nftables": (
            "nft add table inet cyberdome_quarantine\n"
            "nft add chain inet cyberdome_quarantine in '{ type filter hook input priority -10; policy drop; }'\n"
            "nft add rule inet cyberdome_quarantine in ip saddr { %s } accept" % keep_s),
        "edr_api": "POST /v1/hosts/%s/contain {\"reason\": \"cyber-dome\"}" % host,
    }


def waf_rate_limit(service: str, per_ip_rps: int, prefixes: List[str]) -> Dict[str, str]:
    nets = [n for n in (_safe_net(p) for p in prefixes) if n]
    return {
        "waf_json": ('{"service": "%s", "rule": "rate_limit", "per_ip_rps": %d, "challenge": "js", '
                     '"deprioritise_cidrs": %s}' % (service, per_ip_rps, str(nets).replace("'", '"'))),
        "nginx": "limit_req_zone $binary_remote_addr zone=cyberdome:20m rate=%dr/s;" % per_ip_rps,
    }


def bgp_blackhole(prefixes: List[str], service_ip: str) -> Dict[str, str]:
    nets = [n for n in (_safe_net(p) for p in prefixes) if n]
    lines = ["! Remotely-triggered blackhole (RTBH) - ingress source-based, TEXT ONLY"]
    for n in nets:
        lines.append("ip route %s %s Null0 tag 666" % (n.split("/")[0], _mask(n)))
    lines.append("! Service %s is NOT blackholed (destination-based RTBH would take it offline)" % service_ip)
    return {"cisco_ios_style": "\n".join(lines)}


def _mask(cidr: str) -> str:
    return str(ipaddress.ip_network(cidr, strict=False).netmask)


def ics_filter_artifacts(src: str, plc_ip: str, plc: str) -> Dict[str, str]:
    src, plc_ip = _safe_ip(src) or "INVALID", _safe_ip(plc_ip) or "INVALID"
    return {
        "ot_firewall_dpi": ("modbus-filter deny src %s dst %s function-code 5,6,15,16,22,23,90 log"
                            "  ! PLC %s; read codes (1-4) stay allowed; PLC holds last state (fail-safe)" % (src, plc_ip, plc)),
        "note": "Requires a Modbus-aware (DPI) OT firewall; a plain port-502 ACL would also cut legitimate polling.",
    }


def revoke_creds_artifacts(users: List[str]) -> Dict[str, str]:
    safe = [u for u in users if u and u.lower() not in PROTECTED_PRINCIPALS
            and all(c.isalnum() or c in "._-" for c in u)]
    return {
        "windows_powershell": "\n".join("Disable-ADAccount -Identity '%s'; Revoke-AzureADUserAllRefreshToken" % u for u in safe)
                              or "# no valid accounts to revoke",
        "note": "Also reset krbtgt twice if domain-wide credential theft is suspected.",
    }


# --------------------------------------------------------- simulated plane --
class SimulatedNetwork:
    """In-memory enforcement plane. Never touches a real network."""

    def __init__(self, topo: Topology) -> None:
        self.topo = topo
        self.blocked_ips: Set[str] = set()
        self.blackholed_prefixes: Set[str] = set()
        self.isolated: Set[str] = set()
        self.revoked_users: Set[str] = set()
        self.ics_filters: Set[tuple] = set()
        self.rate_limited: Set[str] = set()
        self.signatures: List[str] = []

    def apply(self, a: Action) -> None:
        p = a.params
        if a.kind == "BLOCK_IP":
            self.blocked_ips.update(p.get("ips", []))
        elif a.kind == "BGP_BLACKHOLE":
            self.blackholed_prefixes.update(p.get("prefixes", []))
        elif a.kind == "ISOLATE_HOST":
            self.isolated.add(p["host"])
        elif a.kind == "REVOKE_CREDS":
            self.revoked_users.update(p.get("users", []))
        elif a.kind == "ICS_FILTER":
            self.ics_filters.add((p["src"], p["plc"]))
        elif a.kind == "WAF_RATE_LIMIT":
            self.rate_limited.add(p["service"])

    def blocks_event(self, ev: Dict[str, Any]) -> bool:
        """Would the currently installed controls have stopped this event?"""
        et = ev.get("event_type")
        origin = ev.get("caused_by") or ev.get("src_asset")
        if origin and origin in self.isolated:
            return True          # remote-sourced activity from an isolated host never lands
        if et == "conn":
            return ev.get("dst_ip") in self.blocked_ips or ev.get("asset") in self.isolated
        if et == "ics_command":
            return (ev.get("src_ip"), ev.get("asset")) in self.ics_filters and (
                int(ev.get("fc", 0)) in MODBUS_WRITE_FC or int(ev.get("fc", 0)) in MODBUS_PROGRAM_FC)
        if et == "auth":
            return ev.get("user") in self.revoked_users
        return False


# ----------------------------------------------------------- the planner ----
class CountermeasurePlanner:
    def __init__(self, topo: Topology, net: SimulatedNetwork) -> None:
        self.topo, self.net = topo, net
        self._n = 0
        self._by_sig: Dict[tuple, Action] = {}

    def _mk(self, inc: Incident, kind: str, target: str, desc: str, disruption: str, ts: float,
            params: Dict[str, Any], artifacts: Dict[str, str], collateral: Optional[List[str]] = None) -> Optional[Action]:
        sig = (inc.id, kind, target)
        prev = self._by_sig.get(sig)
        if prev is not None:
            # Re-offer only actions that were deferred for low confidence.
            return prev if prev.status == "DEFERRED_LOW_CONFIDENCE" else None
        self._n += 1
        collateral = collateral or []
        life = [c for c in collateral if self.topo.assets.get(c) and self.topo.assets[c].life_critical]
        a = Action(id="ACT-%03d" % self._n, incident_id=inc.id, kind=kind, target=target, description=desc,
                   disruption=disruption, params=params, artifacts=artifacts, collateral=collateral, ts_planned=ts)
        if disruption == "high" or life:
            a.requires_hitl = True
            a.hitl_reason = ("Action would impact life-critical service(s): %s" % ", ".join(life)
                             if life else "High-disruption action on critical infrastructure")
        self._by_sig[sig] = a
        return a

    def plan(self, inc: Incident, ts: float, new_alert) -> List[Action]:
        out: List[Optional[Action]] = []
        tc = inc.threat_class
        if tc == "DDOS":
            out += self._ddos(inc, ts)
        elif tc == "WIPER":
            out += self._wiper(inc, ts)
        elif tc == "APT_LATERAL":
            out += self._apt(inc, ts)
        elif tc == "ICS_INTRUSION":
            out += self._ics(inc, ts)
        elif tc == "RECON":
            ips = inc.iocs.get("ips", [])
            if ips and inc.confidence >= 0.6:
                out.append(self._mk(inc, "BLOCK_IP", ",".join(ips), "Block scanning source(s) at the perimeter",
                                    "none", ts, {"ips": ips}, block_ip_artifacts(ips[0], inc.id)))
        return [a for a in out if a]

    # -- per threat class ---------------------------------------------------
    def _ddos(self, inc, ts):
        svc = inc.primary_asset
        svc_ip = self.topo.assets[svc].ip
        pfx = inc.iocs.get("prefixes", [])
        acts = [self._mk(inc, "WAF_RATE_LIMIT", svc, "Per-IP rate limit + JS challenge for %s" % svc, "none", ts,
                         {"service": svc, "per_ip_rps": 20, "prefixes": pfx}, waf_rate_limit(svc, 20, pfx))]
        if pfx:
            acts.append(self._mk(inc, "BGP_BLACKHOLE", ",".join(pfx),
                                 "Source-based RTBH for attacking prefixes (service stays online)", "low", ts,
                                 {"prefixes": pfx, "service_ip": svc_ip}, bgp_blackhole(pfx, svc_ip)))
        return acts

    def _wiper(self, inc, ts):
        acts = []
        for host in inc.assets:
            a = self.topo.assets[host]
            keep = ["10.0.0.1"]
            critical_cascade = self.topo.impacted_by_loss(host)
            disruption = "medium" if a.kind in ("file_server", "workstation") else "high"
            acts.append(self._mk(inc, "ISOLATE_HOST", host,
                                 "Isolate %s (%s) from the network; keep EDR channel" % (host, a.name), disruption, ts,
                                 {"host": host}, isolate_host_artifacts(a.ip, host, keep), [host] + critical_cascade))
        users = [u for u in inc.iocs.get("users", []) if u.lower() not in PROTECTED_PRINCIPALS]
        if users:
            acts.append(self._mk(inc, "REVOKE_CREDS", ",".join(users), "Revoke abused privileged account(s)", "low", ts,
                                 {"users": users}, revoke_creds_artifacts(users)))
        ips = [i for i in inc.iocs.get("ips", []) if not is_internal(i)]
        if ips:
            acts.append(self._mk(inc, "BLOCK_IP", ",".join(ips), "Block VPN entry source(s) used by the intruder",
                                 "none", ts, {"ips": ips}, block_ip_artifacts(ips[0], inc.id)))
        return acts

    def _apt(self, inc, ts):
        acts = []
        c2 = [i for i in inc.iocs.get("ips", []) if not is_internal(i)]
        if c2:
            acts.append(self._mk(inc, "BLOCK_IP", ",".join(c2), "Sever C2 channel at the perimeter", "none", ts,
                                 {"ips": c2}, block_ip_artifacts(c2[0], inc.id)))
        hosts = [h for h in inc.assets if self.topo.assets[h].kind != "domain_controller"]
        for host in hosts:
            a = self.topo.assets[host]
            acts.append(self._mk(inc, "ISOLATE_HOST", host, "Isolate compromised host %s" % host, "low", ts,
                                 {"host": host}, isolate_host_artifacts(a.ip, host, ["10.0.0.1"]), [host]))
        users = [u for u in inc.iocs.get("users", []) if u.lower() not in PROTECTED_PRINCIPALS]
        if users and inc.phase in ("credential_access", "lateral_movement", "exfiltration"):
            acts.append(self._mk(inc, "REVOKE_CREDS", ",".join(users), "Revoke credentials exposed by LSASS dump", "low",
                                 ts, {"users": users}, revoke_creds_artifacts(users)))
        return acts

    def _ics(self, inc, ts):
        acts = []
        for al in inc.alerts:
            d = al.data
            if not d.get("src") or not d.get("plc"):
                continue
            plc_ip = self.topo.assets[d["plc"]].ip
            collateral = [d["plc"]] + self.topo.impacted_by_loss(d["plc"])
            acts.append(self._mk(inc, "ICS_FILTER", "%s->%s" % (d["src"], d["plc"]),
                                 "Block Modbus/TCP writes from %s to %s (fail-safe: PLC holds last state)" % (d["src"], d["plc"]),
                                 "high", ts, {"src": d["src"], "plc": d["plc"]},
                                 ics_filter_artifacts(d["src"], plc_ip, d["plc"]), collateral))
        return acts


# --------------------------------------------------------------- the gate ---
class AutonomyGate:
    """Decides, per action, whether it may run autonomously or needs a human."""

    def __init__(self, hitl_mode: str = "auto-approve") -> None:
        if hitl_mode not in ("auto-approve", "auto-deny", "pending"):
            raise ValueError("hitl_mode must be auto-approve | auto-deny | pending")
        self.mode = hitl_mode

    def decide(self, action: Action, inc: Incident, ts: float) -> str:
        """Return one of EXECUTED / HELD_HITL / APPROVED / DENIED / DEFERRED_LOW_CONFIDENCE."""
        if action.requires_hitl:
            if self.mode == "pending":
                return "HELD_HITL"
            return "APPROVED" if self.mode == "auto-approve" else "DENIED"
        need = AUTONOMY_CONFIDENCE.get(action.disruption, 0.99)
        if inc.confidence < need:
            return "DEFERRED_LOW_CONFIDENCE"
        return "EXECUTED"


def execute(action: Action, net: SimulatedNetwork, decision: str, now: float) -> float:
    """Apply an action to the SIMULATED network; return effective time."""
    if decision in ("EXECUTED", "APPROVED"):
        eff = now + ACTION_PUSH_S + (HUMAN_APPROVAL_S if decision == "APPROVED" else 0.0)
        net.apply(action)
        action.status = decision
        action.ts_executed = eff
        return eff
    action.status = decision
    return now
