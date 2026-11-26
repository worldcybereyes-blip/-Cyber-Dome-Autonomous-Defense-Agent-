"""Synthetic national critical-infrastructure topology.

Eight sectors, ~25 assets, explicit cross-sector dependencies. Addresses use
RFC1918 (internal) and RFC5737/RFC2544 documentation ranges (external), so
nothing here can collide with a real public host.
"""
from __future__ import annotations

from collections import deque
from typing import Dict, List, Set

from .models import Asset


def _assets() -> List[Asset]:
    A = Asset
    return [
        # energy
        A("EN-PLC-01", "Substation 7 PLC", "energy", "plc", "10.10.1.11", "OT"),
        A("EN-PLC-02", "Substation 9 PLC", "energy", "plc", "10.10.1.12", "OT"),
        A("EN-HMI-01", "Grid control HMI", "energy", "hmi", "10.10.2.21", "OT"),
        A("EN-DC-01", "Energy domain controller", "energy", "domain_controller", "10.10.3.5"),
        A("EN-WS-14", "Engineering workstation 14", "energy", "workstation", "10.10.4.14"),
        # healthcare
        A("HC-ICU-01", "ICU monitoring gateway", "healthcare", "icu_gateway", "10.20.1.10", life_critical=True),
        A("HC-EHR-01", "Electronic health records", "healthcare", "app_server", "10.20.2.10"),
        A("HC-FS-01", "Hospital file server", "healthcare", "file_server", "10.20.3.10"),
        A("HC-WS-07", "Clinical workstation 07", "healthcare", "workstation", "10.20.4.7"),
        # finance
        A("FN-WEB-01", "Retail banking portal", "finance", "web_frontend", "10.30.1.10", "DMZ"),
        A("FN-SWIFT-01", "Interbank payments switch", "finance", "app_server", "10.30.2.10"),
        A("FN-DC-01", "Finance domain controller", "finance", "domain_controller", "10.30.3.5"),
        # telecom
        A("TC-CORE-01", "National core router", "telecom", "router", "10.40.1.1"),
        A("TC-DNS-01", "Carrier DNS resolver", "telecom", "dns", "10.40.1.53"),
        # defense
        A("DF-C2-01", "Command network gateway", "defense", "gateway", "10.50.1.10"),
        A("DF-DC-01", "Defense domain controller", "defense", "domain_controller", "10.50.3.5"),
        A("DF-WS-03", "Staff workstation 03", "defense", "workstation", "10.50.4.3"),
        # government
        A("GV-FS-01", "Ministry file server", "government", "file_server", "10.60.3.10"),
        A("GV-DC-01", "Government domain controller", "government", "domain_controller", "10.60.3.5"),
        A("GV-WS-22", "Civil service workstation 22", "government", "workstation", "10.60.4.22"),
        # emergency services
        A("EM-DISP-01", "National emergency dispatch", "emergency", "dispatch", "10.70.1.10", life_critical=True),
        # water
        A("WT-PLC-01", "Pumping station PLC", "water", "plc", "10.80.1.11", "OT"),
        A("WT-HMI-01", "Water SCADA HMI", "water", "hmi", "10.80.2.21", "OT"),
    ]


# provider -> assets that depend on it (power, connectivity, data)
_DEPENDENCIES = {
    "EN-PLC-01": ["HC-ICU-01"],            # substation 7 feeds the hospital
    "EN-PLC-02": ["EM-DISP-01"],           # substation 9 feeds dispatch centre
    "TC-CORE-01": ["HC-ICU-01", "EM-DISP-01", "DF-C2-01"],
    "HC-FS-01": ["HC-EHR-01"],
}

# deliberate cross-segment links (including the IT/OT weakness)
_EXTRA_EDGES = [
    ("EN-WS-14", "EN-HMI-01"),
    ("EN-WS-14", "EN-PLC-01"),     # flat engineering segment: weakness exploited in the campaign
    ("EN-WS-14", "EN-PLC-02"),
    ("EN-HMI-01", "EN-PLC-01"),
    ("EN-HMI-01", "EN-PLC-02"),
    ("GV-FS-01", "HC-FS-01"),      # inter-ministry data exchange
    ("TC-CORE-01", "EN-DC-01"),
    ("TC-CORE-01", "FN-WEB-01"),
    ("TC-CORE-01", "HC-EHR-01"),
    ("TC-CORE-01", "DF-C2-01"),
    ("TC-CORE-01", "GV-FS-01"),
    ("TC-CORE-01", "EM-DISP-01"),
    ("TC-CORE-01", "HC-ICU-01"),
    ("TC-CORE-01", "TC-DNS-01"),
    ("EN-PLC-01", "HC-ICU-01"),    # power feed (physical dependency)
    ("EN-PLC-02", "EM-DISP-01"),
    ("WT-HMI-01", "WT-PLC-01"),
]


class Topology:
    def __init__(self) -> None:
        self.assets: Dict[str, Asset] = {a.id: a for a in _assets()}
        self.by_ip: Dict[str, str] = {a.ip: a.id for a in self.assets.values()}
        self.adj: Dict[str, Set[str]] = {k: set() for k in self.assets}
        self.dependents: Dict[str, List[str]] = {k: list(v) for k, v in _DEPENDENCIES.items()}
        self._wire()

    def _link(self, a: str, b: str) -> None:
        if a in self.adj and b in self.adj and a != b:
            self.adj[a].add(b)
            self.adj[b].add(a)

    def _wire(self) -> None:
        by_sector: Dict[str, List[Asset]] = {}
        for a in self.assets.values():
            by_sector.setdefault(a.sector, []).append(a)
        for members in by_sector.values():
            it = [m for m in members if m.zone != "OT"]
            for i, x in enumerate(it):
                for y in it[i + 1:]:
                    self._link(x.id, y.id)
        for a, b in _EXTRA_EDGES:
            self._link(a, b)

    # ------------------------------------------------------------------ API
    def sector_of(self, asset_id: str) -> str:
        a = self.assets.get(asset_id)
        return a.sector if a else "unknown"

    def asset_for_ip(self, ip: str):
        aid = self.by_ip.get(ip)
        return self.assets.get(aid) if aid else None

    def blast_radius(self, asset_id: str, hops: int = 2) -> Dict[str, int]:
        """BFS reachable set (asset -> hop distance) within `hops` lateral hops."""
        if asset_id not in self.adj:
            return {}
        dist = {asset_id: 0}
        q = deque([asset_id])
        while q:
            cur = q.popleft()
            if dist[cur] >= hops:
                continue
            for nxt in self.adj[cur]:
                if nxt not in dist:
                    dist[nxt] = dist[cur] + 1
                    q.append(nxt)
        return dist

    def impacted_by_loss(self, asset_id: str) -> List[str]:
        """Assets that transitively depend on `asset_id` (excluding itself)."""
        seen: List[str] = []
        stack = list(self.dependents.get(asset_id, []))
        while stack:
            cur = stack.pop()
            if cur in seen or cur == asset_id:
                continue
            seen.append(cur)
            stack.extend(self.dependents.get(cur, []))
        return sorted(seen)

    def life_critical_ids(self) -> List[str]:
        return sorted(a.id for a in self.assets.values() if a.life_critical)

    def sectors(self) -> List[str]:
        return sorted({a.sector for a in self.assets.values()})
