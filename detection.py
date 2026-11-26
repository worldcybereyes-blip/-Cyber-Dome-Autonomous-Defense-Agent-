"""Streaming detectors.

Each detector consumes one event at a time and may emit Alerts. Detectors only
use behavioural fields - never the simulation's ground-truth labels (`gt`,
`scn`), which the engine strips before delivery.

Confidence for multi-indicator detections is a noisy-OR of indicator weights:
    confidence = 1 - prod(1 - w_i)
so independent weak signals combine into a strong one without any single
signal being decisive.
"""
from __future__ import annotations

import math
import re
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from .config import (ALLOWLIST_EXTERNAL_IPS, ICS_WHITELIST, MODBUS_PROGRAM_FC,
                     MODBUS_READ_FC, MODBUS_WRITE_FC, SERVICE_CAPACITY_RPS,
                     is_internal)
from .models import Alert
from .topology import Topology

Event = Dict[str, Any]


class Context:
    """State shared between detectors (kept deliberately small)."""

    def __init__(self) -> None:
        self.ext_auth: Dict[str, List[Tuple[float, str, str, str]]] = {}
        self.last_dns: Dict[str, Tuple[float, str]] = {}
        self.known_ips: Set[str] = set()
        self.alerted_c2: Set[Tuple[str, str]] = set()

    def recent_external_auth(self, asset: str, ts: float, window: float = 600.0):
        return [r for r in self.ext_auth.get(asset, []) if ts - r[0] <= window]


class Evidence:
    """Noisy-OR evidence accumulator keyed by an arbitrary entity."""

    def __init__(self) -> None:
        self._w: Dict[str, Dict[str, float]] = {}

    def add(self, key: str, indicator: str, weight: float) -> Optional[float]:
        d = self._w.setdefault(key, {})
        if indicator in d:
            return None
        d[indicator] = weight
        return self.score(key)

    def score(self, key: str) -> float:
        p = 1.0
        for w in self._w.get(key, {}).values():
            p *= (1.0 - w)
        return 1.0 - p


class BaseDetector:
    name = "base"

    def __init__(self, topo: Topology, ctx: Context) -> None:
        self.topo = topo
        self.ctx = ctx

    def process(self, ev: Event) -> List[Alert]:       # pragma: no cover - interface
        raise NotImplementedError

    def mk(self, ev: Event, threat: str, key: str, phase: str, conf: float, mitre,
           iocs: Dict[str, Any], evidence: str, data: Optional[Dict[str, Any]] = None,
           asset: Optional[str] = None) -> Alert:
        aid = asset or ev["asset"]
        clean: Dict[str, List[str]] = {}
        for k, v in iocs.items():
            vals = sorted({str(x) for x in v if x})
            if vals:
                clean[k] = vals
        return Alert(id="", ts=float(ev["ts"]), detector=self.name, threat_class=threat,
                     incident_key=key, sector=self.topo.sector_of(aid), asset=aid, phase=phase,
                     confidence=round(min(0.99, conf), 3), mitre=list(dict.fromkeys(mitre)),
                     iocs=clean, evidence=evidence, data=data or {})


# --------------------------------------------------------------------- recon
class ReconDetector(BaseDetector):
    """External source touching many distinct ports of one host in a short window."""
    name = "recon_scan"
    WINDOW_S = 10.0
    PORT_THRESHOLD = 15

    def __init__(self, topo, ctx):
        super().__init__(topo, ctx)
        self._hist: Dict[Tuple[str, str], Deque[Tuple[float, int]]] = {}
        self._fired: Set[Tuple[str, str]] = set()

    def process(self, ev):
        if ev["event_type"] != "conn" or "dst_port" not in ev:
            return []
        src, dst = ev.get("src_ip", ""), ev.get("dst_ip", "")
        if is_internal(src) or not is_internal(dst):
            return []
        k = (src, dst)
        h = self._hist.setdefault(k, deque())
        h.append((float(ev["ts"]), int(ev["dst_port"])))
        while h and ev["ts"] - h[0][0] > self.WINDOW_S:
            h.popleft()
        ports = {p for _, p in h}
        if len(ports) >= self.PORT_THRESHOLD and k not in self._fired:
            self._fired.add(k)
            return [self.mk(ev, "RECON", "RECON:" + ev["asset"], "reconnaissance", 0.65,
                            ["T1595", "T1046"], {"ips": [src]},
                            "External host %s probed %d distinct ports on %s within %.0fs"
                            % (src, len(ports), ev["asset"], self.WINDOW_S),
                            {"ports": len(ports)})]
        return []


# ---------------------------------------------------------------------- ddos
class DDoSDetector(BaseDetector):
    """EWMA baseline per service; alerts on z-score + multiplicative jump."""
    name = "ddos_volumetric"
    ALPHA = 0.05
    WARMUP = 30
    Z_THRESHOLD = 6.0
    RATIO = 3.0

    def __init__(self, topo, ctx):
        super().__init__(topo, ctx)
        self.st: Dict[str, Dict[str, Any]] = {}
        self.frozen: Dict[str, Dict[str, float]] = {}

    def process(self, ev):
        if ev["event_type"] != "flow_agg":
            return []
        a = ev["asset"]
        rps = float(ev["rps"])
        s = self.st.setdefault(a, {"mean": rps, "var": (0.1 * rps) ** 2, "umean": float(ev["unique_src"]),
                                   "n": 0, "strikes": 0, "stage": 0, "hist": deque(maxlen=4)})
        std = max(math.sqrt(s["var"]), 0.05 * s["mean"], 1.0)
        z = (rps - s["mean"]) / std
        s["hist"].append((float(ev["ts"]), rps))
        anomalous = s["n"] >= self.WARMUP and z > self.Z_THRESHOLD and rps > self.RATIO * s["mean"]
        if not anomalous:
            diff = rps - s["mean"]
            incr = self.ALPHA * diff
            s["mean"] += incr
            s["var"] = (1 - self.ALPHA) * (s["var"] + diff * incr)
            s["umean"] += self.ALPHA * (float(ev["unique_src"]) - s["umean"])
            s["n"] += 1
            s["strikes"] = 0
            return []
        s["strikes"] += 1
        self.frozen.setdefault(a, {"mean": s["mean"], "std": std, "umean": s["umean"]})
        cap = SERVICE_CAPACITY_RPS.get(a, 8000.0)
        h = list(s["hist"])
        slope = (h[-1][1] - h[0][1]) / max(1e-6, h[-1][0] - h[0][0]) if len(h) >= 2 else 0.0
        shares = ev.get("src_prefix_share") or {}
        prefixes = [p for p, v in shares.items() if p != "other" and v >= 0.05]
        iocs = {"prefixes": prefixes}
        data = {"rps": rps, "z": round(z, 1), "slope_rps_per_s": round(slope, 1), "capacity_rps": cap,
                "baseline_mean": round(self.frozen[a]["mean"], 1), "baseline_std": round(self.frozen[a]["std"], 1),
                "syn_ratio": ev["syn_ratio"], "unique_src": ev["unique_src"],
                "baseline_unique": round(self.frozen[a]["umean"], 1)}
        out: List[Alert] = []
        if s["strikes"] >= 2 and s["stage"] == 0:
            s["stage"] = 1
            conf = 0.55 + min(0.25, z / 80.0) + (0.1 if ev["syn_ratio"] > 0.3 else 0.0) \
                + (0.1 if ev["unique_src"] > 3 * s["umean"] else 0.0)
            out.append(self.mk(ev, "DDOS", "DDOS:" + a, "pre_impact", conf, ["T1498", "T1498.001"], iocs,
                               "Request rate %.0f rps is %.1f sigma above baseline %.0f rps; SYN ratio %.2f; "
                               "%d unique sources (baseline %.0f)" % (rps, z, self.frozen[a]["mean"],
                                                                      ev["syn_ratio"], ev["unique_src"], s["umean"]),
                               data))
        if rps >= 0.8 * cap and s["stage"] == 1:
            s["stage"] = 2
            out.append(self.mk(ev, "DDOS", "DDOS:" + a, "impact", 0.97, ["T1498", "T1498.001"], iocs,
                               "Service saturation: %.0f rps >= 80%% of capacity (%.0f rps)" % (rps, cap), data))
        return out


# --------------------------------------------------------------------- wiper
_WIPER_PATTERNS = [
    ("shadow_copy_deletion", re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows", re.I), 0.55, "T1490"),
    ("backup_catalog_deletion", re.compile(r"wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)", re.I), 0.50, "T1490"),
    ("boot_recovery_disabled", re.compile(r"bcdedit(\.exe)?.*recoveryenabled\s+no", re.I), 0.50, "T1490"),
    ("event_log_cleared", re.compile(r"wevtutil(\.exe)?\s+cl\s", re.I), 0.40, "T1070.001"),
]


class WiperDetector(BaseDetector):
    name = "wiper_behaviour"
    ENTROPY_THRESHOLD = 6.5
    Z_THRESHOLD = 8.0

    def __init__(self, topo, ctx):
        super().__init__(topo, ctx)
        self.ev = Evidence()
        self.base: Dict[str, Dict[str, float]] = {}
        self.smb: Dict[str, Dict[str, float]] = {}

    def _ext_iocs(self, asset: str, ts: float) -> Dict[str, List[str]]:
        rows = self.ctx.recent_external_auth(asset, ts)
        return {"ips": [r[1] for r in rows], "fingerprints": [r[2] for r in rows], "users": [r[3] for r in rows]}

    def process(self, ev):
        et, a, ts = ev["event_type"], ev["asset"], float(ev["ts"])
        if et == "process":
            return self._process(ev, a, ts)
        if et == "file_activity":
            return self._files(ev, a, ts)
        if et == "disk_write":
            tgt = str(ev.get("target", ""))
            if "physicaldrive" in tgt.lower() and int(ev.get("offset", -1)) == 0:
                score = self.ev.add(a, "mbr_overwrite", 0.95)
                if score is not None:
                    return [self.mk(ev, "WIPER", "WIPER", "impact", score, ["T1561.002"],
                                    dict(self._ext_iocs(a, ts), processes=[ev.get("image", "")],
                                         ptrees=[ev.get("ptree", "")]),
                                    "Raw write to sector 0 of %s by %s (MBR overwrite)" % (tgt, ev.get("image", "?")))]
        if et == "conn" and ev.get("dst_port") == 445 and ev.get("share") in ("ADMIN$", "C$"):
            s = self.smb.setdefault(a, {})
            s[ev["dst_ip"]] = ts
            recent = [d for d, t in s.items() if ts - t <= 60]
            if len(recent) >= 2:
                score = self.ev.add(a, "smb_admin_share_spread", 0.60)
                if score is not None:
                    return [self.mk(ev, "WIPER", "WIPER", "lateral_movement", score, ["T1021.002"],
                                    dict(self._ext_iocs(a, ts), ips=[], ptrees=[ev.get("ptree", "")]),
                                    "%s pushed payloads over administrative shares to %d hosts within 60s"
                                    % (a, len(recent)))]
        return []

    def _process(self, ev, a, ts):
        cmd = str(ev.get("cmdline", ""))
        hits = [(n, w, t) for n, rx, w, t in _WIPER_PATTERNS if rx.search(cmd)]
        out_score, names, techs = None, [], []
        for n, w, t in hits:
            sc = self.ev.add(a, n, w)
            if sc is not None:
                out_score = sc
                names.append(n)
                techs.append(t)
        if out_score is None:
            return []
        iocs = dict(self._ext_iocs(a, ts), processes=[ev.get("parent", "")], ptrees=[ev.get("ptree", "")],
                    cmdlines=[cmd])
        return [self.mk(ev, "WIPER", "WIPER", "pre_impact", out_score, techs, iocs,
                        "Recovery-inhibition command on %s: %s (%s)" % (a, cmd, ", ".join(names)))]

    def _files(self, ev, a, ts):
        rate = float(ev.get("files_modified", 0))
        ent = float(ev.get("avg_entropy", 0))
        b = self.base.setdefault(a, {"mean": rate, "var": 4.0, "n": 0})
        std = max(math.sqrt(b["var"]), 1.0)
        z = (rate - b["mean"]) / std
        if b["n"] >= 10 and z > self.Z_THRESHOLD and ent > self.ENTROPY_THRESHOLD:
            score = self.ev.add(a, "mass_high_entropy_writes", 0.85)
            if score is not None:
                return [self.mk(ev, "WIPER", "WIPER", "impact", score, ["T1485"],
                                dict(self._ext_iocs(a, ts), processes=[ev.get("image", "")],
                                     ptrees=[ev.get("ptree", "")]),
                                "File modification rate %.0f/s (%.1f sigma) with entropy %.1f on %s"
                                % (rate, z, ent, a),
                                {"files_modified_per_s": rate, "entropy": ent})]
            return []
        if z <= 4.0:                       # never learn from anomalous samples
            diff = rate - b["mean"]
            b["mean"] += 0.05 * diff
            b["var"] = 0.95 * (b["var"] + 0.05 * diff * diff)
            b["n"] += 1
        return []


# ----------------------------------------------------------------------- apt
_OFFICE = {"winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe"}
_SHELLS = {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
_ENC = re.compile(r"-enc(odedcommand)?\s+\S+", re.I)


class AptDetector(BaseDetector):
    name = "apt_lateral"
    LEARNING_S = 120.0
    BEACON_MIN_EVENTS = 9
    BEACON_CV = 0.15
    EXFIL_BYTES = 50_000_000

    def __init__(self, topo, ctx):
        super().__init__(topo, ctx)
        self.ev = Evidence()
        self.known_ntlm: Set[Tuple[str, str]] = set()
        self.fails: Dict[Tuple[str, str, str], Deque[float]] = {}
        self.conns: Dict[Tuple[str, str], Deque[float]] = {}
        self.bytes: Dict[Tuple[str, str], Deque[Tuple[float, int]]] = {}

    @staticmethod
    def _key(host: str) -> str:
        return "APT:" + host

    def _origin(self, ev) -> str:
        if ev.get("caused_by"):
            return ev["caused_by"]
        sa = ev.get("src_asset")
        if sa:
            return sa
        a = self.topo.asset_for_ip(ev.get("src_ip", ""))
        return a.id if a else ev["asset"]

    def process(self, ev):
        et, ts = ev["event_type"], float(ev["ts"])
        a = ev["asset"]
        if et == "dns":
            self.ctx.last_dns[a] = (ts, str(ev.get("query", "")))
            return []
        if et == "process":
            return self._process(ev, a, ts)
        if et == "process_access":
            if str(ev.get("target", "")).lower() == "lsass.exe" and re.search(r"minidump|comsvcs", str(ev.get("cmdline", "")), re.I):
                sc = self.ev.add(a, "lsass_dump", 0.80)
                if sc is not None:
                    return [self.mk(ev, "APT_LATERAL", self._key(a), "credential_access", sc, ["T1003.001"],
                                    {"ptrees": [ev.get("ptree", "")], "users": [ev.get("user", "")],
                                     "cmdlines": [ev.get("cmdline", "")]},
                                    "%s opened LSASS memory via %s (credential dumping)" % (ev.get("image"), "comsvcs MiniDump"))]
            return []
        if et == "auth":
            return self._auth(ev, a, ts)
        if et == "conn":
            return self._conn(ev, a, ts)
        return []

    def _process(self, ev, a, ts):
        parent, image = str(ev.get("parent", "")).lower(), str(ev.get("image", "")).lower()
        cmd = str(ev.get("cmdline", ""))
        inds: List[Tuple[str, float, str]] = []
        if parent in _OFFICE and image in _SHELLS:
            inds.append(("office_spawned_shell", 0.50, "T1204.002"))
            inds.append(("script_interpreter", 0.0, "T1059.001"))
        if _ENC.search(cmd):
            inds.append(("encoded_command", 0.35, "T1027"))
        if image == "psexesvc.exe" or re.search(r"\\\\\S+\s+create", cmd, re.I):
            inds.append(("remote_service_exec", 0.70, "T1569.002"))
        if not inds:
            return []
        host = self._origin(ev) if ev.get("caused_by") else a
        score, techs, names = None, [], []
        for n, w, t in inds:
            sc = self.ev.add(host, n, w)
            if sc is not None and w > 0:
                score, names = sc, names + [n]
            if sc is not None:
                techs.append(t)
        if score is None:
            return []
        phase = "lateral_movement" if "remote_service_exec" in names else "exploitation"
        return [self.mk(ev, "APT_LATERAL", self._key(host), phase, score, techs,
                        {"ptrees": [ev.get("ptree", "")], "users": [ev.get("user", "")], "cmdlines": [cmd],
                         "processes": [ev.get("parent", "")] if phase == "exploitation" else []},
                        "%s on %s: %s -> %s (%s)" % (", ".join(names), a, ev.get("parent"), ev.get("image"), cmd[:80]))]

    def _auth(self, ev, a, ts):
        src = ev.get("src_ip", "")
        method, res = ev.get("method", ""), ev.get("result", "")
        if not is_internal(src) and res == "success":
            self.ctx.ext_auth.setdefault(a, []).append((ts, src, str(ev.get("client_fp", "")), str(ev.get("user", ""))))
            return []
        origin = self._origin(ev)
        out: List[Alert] = []
        if res == "failure":
            q = self.fails.setdefault((src, a, method), deque())
            q.append(ts)
            while q and ts - q[0] > 30:
                q.popleft()
            if len(q) >= 8:
                sc = self.ev.add(origin, "bruteforce:" + a, 0.60)
                if sc is not None:
                    out.append(self.mk(ev, "APT_LATERAL", self._key(origin), "credential_access", sc, ["T1110"],
                                       {"users": [ev.get("user", "")]},
                                       "%d failed %s logons from %s to %s within 30s" % (len(q), method, origin, a)))
            return out
        if method == "NTLM" and res == "success":
            pair = (origin, a)
            if ts <= self.LEARNING_S:
                self.known_ntlm.add(pair)
            elif pair not in self.known_ntlm:
                sc = self.ev.add(origin, "new_ntlm_pair:" + a, 0.60)
                if sc is not None:
                    out.append(self.mk(ev, "APT_LATERAL", self._key(origin), "lateral_movement", sc, ["T1550.002"],
                                       {"users": [ev.get("user", "")]},
                                       "First-seen NTLM logon %s -> %s (baseline is Kerberos); pass-the-hash pattern"
                                       % (origin, a)))
        return out

    def _conn(self, ev, a, ts):
        src, dst = ev.get("src_ip", ""), ev.get("dst_ip", "")
        if not is_internal(src) or is_internal(dst) or dst in ALLOWLIST_EXTERNAL_IPS:
            return []
        out: List[Alert] = []
        key = (a, dst)
        q = self.conns.setdefault(key, deque(maxlen=40))
        q.append(ts)
        if len(q) >= self.BEACON_MIN_EVENTS:
            ts_list = list(q)[-self.BEACON_MIN_EVENTS:]
            iv = [b - c for c, b in zip(ts_list[:-1], ts_list[1:])]
            m = sum(iv) / len(iv)
            sd = math.sqrt(sum((x - m) ** 2 for x in iv) / len(iv))
            cv = sd / m if m > 0 else 9.9
            if cv < self.BEACON_CV and 5 <= m <= 900:
                sc = self.ev.add(a, "beacon:" + dst, 0.80)
                if sc is not None:
                    self.ctx.alerted_c2.add((a, dst))
                    dns = self.ctx.last_dns.get(a)
                    out.append(self.mk(ev, "APT_LATERAL", self._key(a), "c2", sc, ["T1071.001"],
                                       {"ips": [dst], "ptrees": [ev.get("ptree", "")],
                                        "domains": [dns[1]] if dns else []},
                                       "Periodic C2 beacon %s -> %s: mean interval %.1fs, CV %.3f over %d connections"
                                       % (a, dst, m, cv, len(ts_list)),
                                       {"mean_interval_s": round(m, 2), "cv": round(cv, 4), "samples": len(ts_list)}))
        b = self.bytes.setdefault(key, deque())
        b.append((ts, int(ev.get("bytes_out", 0))))
        while b and ts - b[0][0] > 60:
            b.popleft()
        vol = sum(x for _, x in b)
        if vol >= self.EXFIL_BYTES:
            sc = self.ev.add(a, "exfil:" + dst, 0.80)
            if sc is not None:
                out.append(self.mk(ev, "APT_LATERAL", self._key(self._origin(ev) if ev.get("caused_by") else a),
                                   "exfiltration", sc, ["T1041"], {"ips": [dst]},
                                   "%.0f MB sent from %s to %s in 60s" % (vol / 1e6, a, dst), {"bytes": vol}))
        return out


# ----------------------------------------------------------------------- ics
class IcsDetector(BaseDetector):
    name = "ics_modbus"
    BURST_WRITES = 4
    BURST_WINDOW_S = 10.0
    PROTECTED_COIL_MAX = 15

    def __init__(self, topo, ctx):
        super().__init__(topo, ctx)
        self.ev = Evidence()
        self.writes: Dict[str, Deque[float]] = {}

    def _iocs(self, src: str, ts: float) -> Dict[str, List[str]]:
        iocs: Dict[str, List[str]] = {}
        sa = self.topo.asset_for_ip(src)
        if sa is not None:
            rows = self.ctx.recent_external_auth(sa.id, ts)
            iocs["ips"] = [r[1] for r in rows]
            iocs["fingerprints"] = [r[2] for r in rows]
            iocs["users"] = [r[3] for r in rows]
            iocs["hosts"] = [sa.id]
        elif not is_internal(src):
            iocs["ips"] = [src]
        return iocs

    def process(self, ev):
        if ev["event_type"] != "ics_command":
            return []
        plc, src, fc, ts = ev["asset"], ev.get("src_ip", ""), int(ev["fc"]), float(ev["ts"])
        key = "ICS:" + src
        wl = ICS_WHITELIST.get(plc, set())
        inds: List[Tuple[str, float, str, str]] = []
        if fc in MODBUS_READ_FC and src not in wl:
            inds.append(("unauthorised_read:" + plc, 0.40, "T0801", "reconnaissance"))
        if fc in MODBUS_WRITE_FC:
            if src not in wl:
                inds.append(("unauthorised_write:" + plc, 0.85, "T0855", "impact"))
            if fc in (5, 15) and int(ev.get("address", 99)) <= self.PROTECTED_COIL_MAX:
                inds.append(("protected_coil_write:" + plc, 0.85, "T0831", "impact"))
            q = self.writes.setdefault(plc, deque())
            q.append(ts)
            while q and ts - q[0] > self.BURST_WINDOW_S:
                q.popleft()
            if len(q) >= self.BURST_WRITES:
                inds.append(("write_burst:" + plc, 0.70, "T0855", "impact"))
        if fc in MODBUS_PROGRAM_FC:
            inds.append(("program_download:" + plc, 0.90, "T0843", "pre_impact"))
        out: List[Alert] = []
        for name, w, tech, phase in inds:
            sc = self.ev.add(key, name, w)
            if sc is None:
                continue
            out.append(self.mk(ev, "ICS_INTRUSION", key, phase, sc, [tech], self._iocs(src, ts),
                               "%s: Modbus fc=%d addr=%s from %s to %s%s" % (
                                   name.split(":")[0], fc, ev.get("address"), src, plc,
                                   " (source is authorised but behaviour is not)" if src in wl else ""),
                               {"fc": fc, "plc": plc, "src": src, "indicator": name.split(":")[0]}))
        return out


# ----------------------------------------------------------------- ioc match
class IocMatchDetector(BaseDetector):
    """Real-time match against IOCs learned from earlier incidents (immune memory)."""
    name = "ioc_match"

    def __init__(self, topo, ctx):
        super().__init__(topo, ctx)
        self._seen: Set[Tuple[str, str]] = set()

    def process(self, ev):
        if ev["event_type"] != "conn":
            return []
        dst = ev.get("dst_ip", "")
        if dst in self.ctx.known_ips and is_internal(ev.get("src_ip", "")):
            origin = ev.get("caused_by") or ev["asset"]
            k = (origin, dst)
            if k in self._seen or k in self.ctx.alerted_c2 or (ev["asset"], dst) in self.ctx.alerted_c2:
                return []
            self._seen.add(k)
            return [self.mk(ev, "APT_LATERAL", "APT:" + origin, "c2", 0.75, ["T1071.001"],
                            {"ips": [dst], "ptrees": [ev.get("ptree", "")]},
                            "%s contacted known malicious infrastructure %s (learned from earlier incident)"
                            % (ev["asset"], dst))]
        return []


class DetectionEngine:
    def __init__(self, topo: Topology) -> None:
        self.ctx = Context()
        self.detectors: List[BaseDetector] = [
            ReconDetector(topo, self.ctx), DDoSDetector(topo, self.ctx), WiperDetector(topo, self.ctx),
            AptDetector(topo, self.ctx), IcsDetector(topo, self.ctx), IocMatchDetector(topo, self.ctx)]
        self._n = 0

    def process(self, ev: Event) -> List[Alert]:
        out: List[Alert] = []
        for d in self.detectors:
            for al in d.process(ev):
                self._n += 1
                al.id = "ALR-%04d" % self._n
                out.append(al)
        return out

    def detector(self, name: str) -> BaseDetector:
        for d in self.detectors:
            if d.name == name:
                return d
        raise KeyError(name)
