"""Synthetic national-scale telemetry generator.

Produces a time-ordered list of event dicts: benign baseline noise (including
deliberate false-positive traps) plus injected attack scenarios.

Every event carries two ground-truth fields, `gt` (bool) and `scn` (str).
The engine STRIPS them before events reach any detector; they exist only so the
evaluation code can measure precision, recall and detection latency honestly.

Attacker infrastructure uses RFC 5737 documentation ranges, so no real host is
ever referenced. No exploit code or real malware is produced anywhere.
"""
from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .config import DEFAULT_DURATION_S
from .topology import Topology

SCENARIO_NAMES = ["ddos", "wiper", "apt", "scada"]

DEFAULT_STARTS = {"ddos": 180, "wiper": 250, "apt": 30, "scada": 400}

C2_IP = "203.0.113.77"
C2_DOMAIN = "cdn-update-sync.example"
SCANNER_IP = "198.51.100.23"
VPN_ABUSE_IP = "192.0.2.44"
VPN_ABUSE_IP_2 = "192.0.2.91"
ACTOR_FP = "ja3:7f3a9c21e0d84b11"
ATTACK_PREFIX_SHARE = {
    "198.51.100.0/24": 0.38,
    "203.0.113.0/24": 0.34,
    "192.0.2.0/24": 0.20,
    "other": 0.08,
}


def _ev(ts: float, etype: str, topo: Topology, asset: str, gt: bool = False,
        scn: str = "baseline", **fields: Any) -> Dict[str, Any]:
    d: Dict[str, Any] = {
        "ts": round(float(ts), 3),
        "event_type": etype,
        "asset": asset,
        "sector": topo.sector_of(asset),
        "gt": gt,
        "scn": scn,
    }
    d.update(fields)
    return d


# ------------------------------------------------------------------ baseline
def _baseline(rng: random.Random, topo: Topology, duration: int,
              flows: Dict, events: List[Dict[str, Any]]) -> None:
    # --- aggregated flow telemetry for two internet-facing services (1 Hz)
    for t in range(duration):
        flows[("FN-WEB-01", t)] = _ev(
            t + 0.5, "flow_agg", topo, "FN-WEB-01",
            rps=round(max(1.0, rng.gauss(220, 25)), 1),
            syn_ratio=round(max(0.0, rng.gauss(0.08, 0.02)), 3),
            unique_src=int(max(1, rng.gauss(180, 20))),
            src_prefix_share={})
        flows[("HC-EHR-01", t)] = _ev(
            t + 0.6, "flow_agg", topo, "HC-EHR-01",
            rps=round(max(1.0, rng.gauss(40, 6)), 1),
            syn_ratio=round(max(0.0, rng.gauss(0.06, 0.02)), 3),
            unique_src=int(max(1, rng.gauss(35, 5))),
            src_prefix_share={})

    # --- routine authentications (Kerberos), one schedule per pair
    pairs = [("EN-WS-14", "EN-DC-01"), ("HC-WS-07", "HC-FS-01"), ("GV-WS-22", "GV-FS-01"),
             ("GV-WS-22", "GV-DC-01"), ("DF-WS-03", "DF-DC-01"), ("FN-WEB-01", "FN-DC-01"),
             ("EN-WS-14", "EN-HMI-01")]
    users = ["jdoe", "asmith", "svc_ops", "mlee"]
    for src, dst in pairs:
        t = rng.uniform(0, 50)
        while t < duration:
            ok = rng.random() > 0.02
            events.append(_ev(t, "auth", topo, dst, user=rng.choice(users), method="Kerberos",
                              result="success" if ok else "failure", logon_type=3,
                              src_ip=topo.assets[src].ip, src_asset=src))
            t += rng.uniform(15, 45)

    # --- benign process activity (includes admin look-alikes that must NOT alert)
    benign_proc = [
        ("explorer.exe", "chrome.exe", "chrome.exe --type=renderer"),
        ("explorer.exe", "winword.exe", "winword.exe report.docx"),
        ("winword.exe", "splwow64.exe", "splwow64.exe 8192"),
        ("explorer.exe", "powershell.exe", "powershell.exe Get-Service"),
        ("cmd.exe", "vssadmin.exe", "vssadmin.exe list shadows"),
        ("services.exe", "svchost.exe", "svchost.exe -k netsvcs"),
    ]
    ws = [a.id for a in topo.assets.values() if a.kind in ("workstation", "file_server")]
    t = 3.0
    while t < duration:
        parent, image, cmd = rng.choice(benign_proc)
        events.append(_ev(t, "process", topo, rng.choice(ws), parent=parent, image=image,
                          cmdline=cmd, user=rng.choice(users)))
        t += rng.expovariate(1 / 10.0)

    # --- file activity on file servers (5 s sampling, per-second rate)
    for aid in ("GV-FS-01", "HC-FS-01"):
        t = 0.0
        while t < duration:
            events.append(_ev(t, "file_activity", topo, aid,
                              files_modified=max(0, int(rng.gauss(6, 2))),
                              files_deleted=max(0, int(rng.gauss(1, 1))),
                              avg_entropy=round(rng.gauss(4.1, 0.4), 2)))
            t += 5.0
    # False-positive trap: nightly backup => very high write rate but LOW entropy
    t = 90.0
    while t < 120.0:
        events.append(_ev(t, "file_activity", topo, "HC-EHR-01",
                          files_modified=max(0, int(rng.gauss(140, 15))), files_deleted=0,
                          avg_entropy=round(rng.gauss(3.0, 0.3), 2)))
        t += 1.0
    for t in range(0, duration, 5):   # baseline for EHR so the trap is meaningful
        if not 90 <= t < 120:
            events.append(_ev(t, "file_activity", topo, "HC-EHR-01",
                              files_modified=max(0, int(rng.gauss(6, 2))), files_deleted=0,
                              avg_entropy=round(rng.gauss(4.1, 0.4), 2)))

    # --- benign outbound connections (irregular) + allow-listed periodic heartbeat
    hosts = [a for a in topo.assets.values() if a.kind == "workstation"]
    for h in hosts:
        t = rng.uniform(0, 30)
        while t < duration:
            events.append(_ev(t, "conn", topo, h.id, src_ip=h.ip,
                              dst_ip="198.18.50.%d" % rng.randint(1, 12), dst_port=443,
                              bytes_out=int(rng.lognormvariate(8, 1)), proto="tcp"))
            t += rng.expovariate(1 / 40.0)
        t = rng.uniform(0, 30)
        while t < duration:
            events.append(_ev(t + rng.uniform(-0.4, 0.4), "conn", topo, h.id, src_ip=h.ip,
                              dst_ip="198.18.100.5", dst_port=443, bytes_out=300, proto="tcp"))
            t += 30.0

    # --- authorised ICS polling (fc 3) and two legitimate HMI writes
    hmi_ip = topo.assets["EN-HMI-01"].ip
    for plc in ("EN-PLC-01", "EN-PLC-02"):
        t = rng.uniform(0, 2)
        while t < duration:
            events.append(_ev(t, "ics_command", topo, plc, src_ip=hmi_ip,
                              dst_ip=topo.assets[plc].ip, fc=3, address=rng.randint(0, 40), value=0))
            t += rng.uniform(1.5, 2.5)
    for t in (100.0, 350.0):
        events.append(_ev(t, "ics_command", topo, "EN-PLC-02", src_ip=hmi_ip,
                          dst_ip=topo.assets["EN-PLC-02"].ip, fc=6, address=200, value=75))


# ----------------------------------------------------------------- scenarios
def _ddos(rng, topo, duration, flows, events, t0):
    web = topo.assets["FN-WEB-01"]
    ports = rng.sample(range(1, 1024), 30)
    for i, p in enumerate(ports):                      # recon precursor
        events.append(_ev(t0 - 40 + i * 0.25, "conn", topo, "FN-WEB-01", True, "ddos",
                          src_ip=SCANNER_IP, dst_ip=web.ip, dst_port=p, bytes_out=60,
                          proto="tcp", flags="S"))
    for s in range(300):
        t = t0 + s
        if t >= duration:
            break
        frac = min(1.0, (s / 25.0) ** 1.5)
        rps = (220 + 52000 * frac) * (1 + rng.gauss(0, 0.03))
        flows[("FN-WEB-01", t)] = _ev(
            t + 0.5, "flow_agg", topo, "FN-WEB-01", True, "ddos",
            rps=round(rps, 1),
            syn_ratio=round(min(0.95, 0.08 + 0.74 * frac + rng.gauss(0, 0.01)), 3),
            unique_src=int(180 + 3300 * frac),
            src_prefix_share=dict(ATTACK_PREFIX_SHARE) if frac > 0.01 else {})


def _wiper(rng, topo, duration, flows, events, t0):
    pt_gv, pt_hc = "GV-FS-01:svc_update#77", "HC-FS-01:svc_update#31"

    def proc(t, asset, parent, image, cmd, ptree, caused=None):
        extra = {"caused_by": caused} if caused else {}
        events.append(_ev(t, "process", topo, asset, True, "wiper", parent=parent, image=image,
                          cmdline=cmd, user="SYSTEM", ptree=ptree, **extra))
    events.append(_ev(t0 - 25, "auth", topo, "GV-FS-01", True, "wiper", user="adm_backup",
                      method="VPN-RDP", result="success", logon_type=10, src_ip=VPN_ABUSE_IP,
                      client_fp=ACTOR_FP))
    proc(t0, "GV-FS-01", "services.exe", "svc_update.exe", "svc_update.exe --run", pt_gv)
    proc(t0 + 5, "GV-FS-01", "svc_update.exe", "vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", pt_gv)
    proc(t0 + 6.5, "GV-FS-01", "svc_update.exe", "wbadmin.exe", "wbadmin.exe delete catalog -quiet", pt_gv)
    proc(t0 + 7, "GV-FS-01", "svc_update.exe", "bcdedit.exe", "bcdedit.exe /set {default} recoveryenabled No", pt_gv)
    proc(t0 + 8, "GV-FS-01", "svc_update.exe", "wevtutil.exe", "wevtutil.exe cl Security", pt_gv)
    gv = topo.assets["GV-FS-01"]
    for i, (dst, share) in enumerate([("HC-FS-01", "ADMIN$"), ("GV-WS-22", "C$"), ("GV-DC-01", "ADMIN$")]):
        events.append(_ev(t0 + 12 + i * 2, "conn", topo, "GV-FS-01", True, "wiper", src_ip=gv.ip,
                          dst_ip=topo.assets[dst].ip, dst_port=445, share=share, bytes_out=2_400_000,
                          proto="tcp", ptree=pt_gv))
    proc(t0 + 20, "HC-FS-01", "svc_update.exe", "vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", pt_hc, "GV-FS-01")
    proc(t0 + 21, "HC-FS-01", "svc_update.exe", "bcdedit.exe", "bcdedit.exe /set {default} recoveryenabled No", pt_hc, "GV-FS-01")
    for s in range(15, 120):
        t = t0 + s
        if t >= duration:
            break
        events.append(_ev(t, "file_activity", topo, "GV-FS-01", True, "wiper",
                          files_modified=int(5 + 900 * min(1.0, (s - 15) / 20.0)),
                          files_deleted=int(2 + 400 * min(1.0, (s - 15) / 20.0)),
                          avg_entropy=round(rng.gauss(7.7, 0.1), 2), image="svc_update.exe", ptree=pt_gv))
        if s >= 25:
            events.append(_ev(t + 0.3, "file_activity", topo, "HC-FS-01", True, "wiper",
                              files_modified=int(5 + 700 * min(1.0, (s - 25) / 20.0)),
                              files_deleted=int(2 + 300 * min(1.0, (s - 25) / 20.0)),
                              avg_entropy=round(rng.gauss(7.6, 0.1), 2), image="svc_update.exe",
                              ptree=pt_hc, caused_by="GV-FS-01"))
    events.append(_ev(t0 + 45, "disk_write", topo, "GV-FS-01", True, "wiper",
                      target=r"\\.\PhysicalDrive0", offset=0, size=512, image="svc_update.exe", ptree=pt_gv))


def _apt(rng, topo, duration, flows, events, t0):
    ws, ws_ip = "EN-WS-14", topo.assets["EN-WS-14"].ip
    df, df_ip = "DF-WS-03", topo.assets["DF-WS-03"].ip
    pt_ws, pt_df = "EN-WS-14:powershell#2201", "DF-WS-03:powershell#415"
    events.append(_ev(t0 - 2, "dns", topo, ws, True, "apt", query=C2_DOMAIN, src_ip=ws_ip))
    events.append(_ev(t0, "process", topo, ws, True, "apt", parent="winword.exe",
                      image="powershell.exe", user="jdoe", ptree=pt_ws,
                      cmdline="powershell.exe -nop -w hidden -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA="))
    for asset, ip, start, pt in ((ws, ws_ip, t0 + 5, pt_ws), (df, df_ip, 110.0, pt_df)):
        t = start
        while t < duration:
            events.append(_ev(t, "conn", topo, asset, True, "apt", src_ip=ip, dst_ip=C2_IP,
                              dst_port=443, bytes_out=int(rng.gauss(420, 30)), proto="tcp", ptree=pt))
            t += 15 + rng.uniform(-1, 1)
    events.append(_ev(200, "process_access", topo, ws, True, "apt", image="rundll32.exe",
                      target="lsass.exe", user="jdoe", ptree=pt_ws,
                      cmdline=r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 612 C:\Temp\l.dmp full"))
    for i in range(12):
        events.append(_ev(240 + i, "auth", topo, "EN-DC-01", True, "apt", user="adm_ops", method="NTLM",
                          result="failure", logon_type=3, src_ip=ws_ip, src_asset=ws))
    events.append(_ev(255, "auth", topo, "EN-DC-01", True, "apt", user="adm_ops", method="NTLM",
                      result="success", logon_type=3, src_ip=ws_ip, src_asset=ws))
    events.append(_ev(262, "process", topo, "EN-DC-01", True, "apt", parent="services.exe",
                      image="PSEXESVC.exe", cmdline="PSEXESVC.exe", user="SYSTEM", caused_by=ws,
                      ptree="EN-DC-01:PSEXESVC#9"))
    for i in range(10):
        events.append(_ev(330 + i * 3, "conn", topo, "EN-DC-01", True, "apt",
                          src_ip=topo.assets["EN-DC-01"].ip, dst_ip=C2_IP, dst_port=443,
                          bytes_out=int(9_000_000 + rng.uniform(-400_000, 400_000)), proto="tcp",
                          caused_by=ws, ptree="EN-DC-01:PSEXESVC#9"))


def _scada(rng, topo, duration, flows, events, t0):
    hmi = topo.assets["EN-HMI-01"]
    src = hmi.ip                       # compromised, AUTHORISED source: behaviour is the only tell
    p1, p2 = topo.assets["EN-PLC-01"], topo.assets["EN-PLC-02"]
    events.append(_ev(t0 - 20, "auth", topo, "EN-HMI-01", True, "scada", user="vendor_support",
                      method="VPN-RDP", result="success", logon_type=10, src_ip=VPN_ABUSE_IP_2,
                      client_fp=ACTOR_FP))

    def cmd(t, plc, fc, addr, val):
        events.append(_ev(t, "ics_command", topo, plc.id, True, "scada", src_ip=src, dst_ip=plc.ip,
                          fc=fc, address=addr, value=val))
    for i in range(8):                                   # open 8 interlock-protected breaker coils
        cmd(t0 + i, p1, 5, i, 0)
    for i in range(5):                                   # corrupt setpoints on PLC-02
        cmd(t0 + 2 + i * 2, p2, 16, 100 + i, 0)
    cmd(t0 + 12, p1, 90, 0, 48000)                       # program download (logic replacement)
    for i in range(11):                                  # continued manipulation
        cmd(t0 + 14 + i, p1, 6, 20 + i, 9999)


SCENARIOS = {"ddos": _ddos, "wiper": _wiper, "apt": _apt, "scada": _scada}


def generate_events(topo: Optional[Topology] = None, seed: int = 1337,
                    duration: int = DEFAULT_DURATION_S,
                    scenarios: Iterable[str] = ("ddos", "wiper", "apt", "scada"),
                    starts: Optional[Dict[str, int]] = None) -> List[Dict[str, Any]]:
    topo = topo or Topology()
    rng = random.Random(seed)
    starts = dict(DEFAULT_STARTS, **(starts or {}))
    flows: Dict = {}
    events: List[Dict[str, Any]] = []
    _baseline(rng, topo, duration, flows, events)
    for name in scenarios:
        if name not in SCENARIOS:
            raise ValueError("unknown scenario: %s (choose from %s)" % (name, ", ".join(SCENARIO_NAMES)))
        SCENARIOS[name](rng, topo, duration, flows, events, starts[name])
    events.extend(flows.values())
    events = [e for e in events if 0 <= e["ts"] <= duration]
    events.sort(key=lambda e: (e["ts"], e["event_type"], e["asset"]))
    return events


# ----------------------------------------------------------------------- I/O
def write_jsonl(events: Iterable[Dict[str, Any]], path: Path) -> int:
    n = 0
    with open(str(path), "w", encoding="utf-8", newline="\n") as fh:
        for e in events:
            fh.write(json.dumps(e, sort_keys=True) + "\n")
            n += 1
    return n


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    with open(str(path), "r", encoding="utf-8-sig") as fh:
        for i, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError as exc:
                raise ValueError("%s line %d: invalid JSON (%s)" % (path, i, exc))
            if "ts" not in obj or "event_type" not in obj or "asset" not in obj:
                raise ValueError("%s line %d: event needs 'ts', 'event_type' and 'asset'" % (path, i))
            out.append(obj)
    out.sort(key=lambda e: float(e["ts"]))
    return out
