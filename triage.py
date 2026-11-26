"""Triage & classification, attribution, trajectory prediction and campaign correlation."""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from . import mitre
from .config import (ETA_PRIOR_S, PHASES, PHASE_BONUS, SECTOR_WEIGHT, THREAT_BASE_SEVERITY,
                     is_internal, prefix24)
from .models import Alert, Incident
from .topology import Topology

_NEXT_PHASE = {
    "reconnaissance": "delivery / attack on the probed asset",
    "delivery": "exploitation",
    "exploitation": "command-and-control establishment",
    "c2": "credential access and lateral movement",
    "credential_access": "lateral movement to domain controller",
    "lateral_movement": "exfiltration or destructive impact",
    "exfiltration": "sustained data theft / staging for impact",
    "pre_impact": "impact (data destruction / service loss / process manipulation)",
    "impact": "full impact (already in progress)",
}


def _phase_idx(p: str) -> int:
    return PHASES.index(p) if p in PHASES else 0


class IncidentManager:
    """Groups alerts into incidents and keeps severity/prediction fresh."""

    def __init__(self, topo: Topology) -> None:
        self.topo = topo
        self.incidents: Dict[str, Incident] = {}
        self._n = 0
        self._wiper_idx = 0
        self._last_wiper_ts = -1e9

    def add(self, alert: Alert) -> Tuple[Incident, bool]:
        """Merge an alert. Returns (incident, is_new_incident)."""
        key = alert.incident_key
        if alert.threat_class == "WIPER":
            if alert.ts - self._last_wiper_ts > 300:
                self._wiper_idx += 1
            self._last_wiper_ts = alert.ts
            key = "WIPER#%d" % self._wiper_idx
        inc = self.incidents.get(key)
        is_new = inc is None
        if inc is None:
            self._n += 1
            inc = Incident(id="INC-%03d" % self._n, threat_class=alert.threat_class, key=key,
                           first_ts=alert.ts, last_ts=alert.ts, primary_asset=alert.asset)
            self.incidents[key] = inc
        inc.alerts.append(alert)
        inc.last_ts = max(inc.last_ts, alert.ts)
        if alert.asset not in inc.assets:
            inc.assets.append(alert.asset)
        if alert.sector not in inc.sectors:
            inc.sectors.append(alert.sector)
        if _phase_idx(alert.phase) >= _phase_idx(inc.phase):
            inc.phase = alert.phase
        inc.confidence = max(inc.confidence, alert.confidence)
        for t in alert.mitre:
            if t not in inc.mitre:
                inc.mitre.append(t)
        for k, vals in alert.iocs.items():
            cur = inc.iocs.setdefault(k, [])
            for v in vals:
                if v not in cur:
                    cur.append(v)
        self.refresh(inc)
        return inc, is_new

    # ------------------------------------------------------------- scoring
    def refresh(self, inc: Incident) -> None:
        inc.severity, inc.severity_detail = self.score(inc)
        inc.blast_radius = self.blast(inc)
        inc.prediction = self.predict(inc)
        inc.attribution = mitre.attribute(inc.mitre)[:2]

    def blast(self, inc: Incident) -> Dict[str, Any]:
        reach: Dict[str, int] = {}
        for a in inc.assets:
            for k, d in self.topo.blast_radius(a, 2).items():
                reach[k] = min(d, reach.get(k, 9))
        dependents: Set[str] = set()
        for a in list(reach):
            dependents.update(self.topo.impacted_by_loss(a))
        sectors = sorted({self.topo.sector_of(a) for a in list(reach) + list(dependents)})
        life = sorted(set(self.topo.life_critical_ids()) & (set(reach) | dependents))
        return {"assets_in_reach": len(reach), "sectors_in_reach": sectors, "life_critical_exposed": life,
                "dependents": sorted(dependents)}

    def score(self, inc: Incident) -> Tuple[float, Dict[str, Any]]:
        base = THREAT_BASE_SEVERITY.get(inc.threat_class, 5.0)
        sector_w = max([SECTOR_WEIGHT.get(s, 0.8) for s in inc.sectors] or [0.8])
        conf_f = 0.6 + 0.4 * inc.confidence
        b = self.blast(inc)
        blast_bonus = min(1.5, 0.05 * b["assets_in_reach"] + 0.2 * max(0, len(b["sectors_in_reach"]) - 1)
                          + (0.5 if b["life_critical_exposed"] else 0.0))
        phase_bonus = PHASE_BONUS.get(inc.phase, 0.0)
        raw = base * sector_w * conf_f + blast_bonus + phase_bonus
        sev = max(1.0, min(10.0, round(raw, 1)))
        return sev, {"base": base, "sector_weight": sector_w, "confidence_factor": round(conf_f, 3),
                     "blast_bonus": round(blast_bonus, 2), "phase_bonus": phase_bonus, "raw": round(raw, 2)}

    # ---------------------------------------------------------- prediction
    def predict(self, inc: Incident) -> Dict[str, Any]:
        last = inc.alerts[-1]
        nxt = _NEXT_PHASE.get(inc.phase, "unknown")
        eta: Optional[float] = None
        basis = "phase-transition prior (tunable, config.ETA_PRIOR_S)"
        if inc.threat_class == "DDOS":
            d = last.data
            cap, rps, slope = d.get("capacity_rps"), d.get("rps"), d.get("slope_rps_per_s")
            nxt = "service saturation"
            if cap and rps is not None:
                if rps >= cap:
                    eta, basis = 0.0, "already above capacity"
                elif slope and slope > 0:
                    eta = round((cap - rps) / slope, 1)
                    basis = "linear extrapolation of request-rate slope (%.0f rps/s) to capacity %.0f rps" % (slope, cap)
        else:
            prior = ETA_PRIOR_S.get(inc.threat_class)
            if prior is not None:
                eta = max(0.0, round(prior - (inc.last_ts - inc.first_ts), 1))
        return {"next_phase": nxt, "eta_s": eta, "basis": basis}


# -------------------------------------------------------------- correlation
def _link_keys(inc: Incident) -> Tuple[Set[str], Set[str]]:
    strong: Set[str] = set()
    weak: Set[str] = set()
    for ip in inc.iocs.get("ips", []):
        strong.add("ip:" + ip)
        if not is_internal(ip):
            weak.add("pfx:" + prefix24(ip))
    for fp in inc.iocs.get("fingerprints", []):
        strong.add("fp:" + fp)
    for d in inc.iocs.get("domains", []):
        strong.add("dom:" + d)
    for p in inc.iocs.get("prefixes", []):
        weak.add("pfx:" + p)
    return strong, weak


def correlate(incidents: List[Incident]) -> List[Dict[str, Any]]:
    """Cluster incidents into campaigns.

    Only STRONG links (an exact shared IP, TLS/client fingerprint or domain) merge
    incidents. WEAK links (same /24 only) never merge - they are reported as
    `associations` between campaigns, because shared hosting prefixes are common
    and merging on them would over-claim coordination.
    """
    parent = {i.id: i.id for i in incidents}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    keys = {i.id: _link_keys(i) for i in incidents}
    by_id = {i.id: i for i in incidents}
    strong_links: List[Dict[str, Any]] = []
    weak_links: List[Dict[str, Any]] = []
    for x in range(len(incidents)):
        for y in range(x + 1, len(incidents)):
            a, b = incidents[x], incidents[y]
            s_sh = keys[a.id][0] & keys[b.id][0]
            w_sh = keys[a.id][1] & keys[b.id][1]
            ts = max(a.first_ts, b.first_ts)
            if s_sh:
                strong_links.append({"a": a.id, "b": b.id, "strength": "strong", "shared": sorted(s_sh), "ts": ts})
                parent[find(a.id)] = find(b.id)
            elif w_sh:
                weak_links.append({"a": a.id, "b": b.id, "strength": "weak", "shared": sorted(w_sh), "ts": ts})
    groups: Dict[str, List[str]] = {}
    for i in incidents:
        groups.setdefault(find(i.id), []).append(i.id)
    campaigns: List[Dict[str, Any]] = []
    cid_of: Dict[str, str] = {}
    n = 0
    for members in sorted(groups.values(), key=lambda m: min(by_id[i].first_ts for i in m)):
        if len(members) < 2:
            continue
        n += 1
        cid = "CMP-%03d" % n
        mlinks = [l for l in strong_links if l["a"] in members and l["b"] in members]
        techs: List[str] = []
        for i in members:
            for t in by_id[i].mitre:
                if t not in techs:
                    techs.append(t)
        sectors = sorted({s for i in members for s in by_id[i].sectors})
        for i in members:
            by_id[i].campaign_id = cid
            cid_of[i] = cid
        campaigns.append({
            "id": cid, "incidents": sorted(members), "sectors": sectors, "links": mlinks,
            "strong_links": len(mlinks), "weak_links": 0, "confidence": 0.9,
            "formed_ts": min(l["ts"] for l in mlinks), "techniques": techs,
            "attribution": mitre.attribute(techs)[:3], "cross_sector": len(sectors) > 1,
            "associations": [],
        })
    # weak associations between distinct clusters / singletons
    by_cmp = {c["id"]: c for c in campaigns}
    for w in weak_links:
        ca, cb = cid_of.get(w["a"], w["a"]), cid_of.get(w["b"], w["b"])
        if ca == cb:
            continue
        entry = {"between": [ca, cb], "shared": w["shared"], "strength": "weak"}
        for c in (ca, cb):
            if c in by_cmp and entry not in by_cmp[c]["associations"]:
                by_cmp[c]["associations"].append(entry)
    return campaigns
