"""Renders per-incident threat assessments in the mandated operational format."""
from __future__ import annotations

from typing import Any, Dict, List

from . import mitre
from .models import Incident

BAR = "=" * 78


def _fmt_t(ts: float) -> str:
    return "T+%06.1fs" % ts


def severity_label(sev: float) -> str:
    if sev >= 9:
        return "CRITICAL"
    if sev >= 7:
        return "HIGH"
    if sev >= 4:
        return "ELEVATED"
    return "GUARDED"


def render_incident(inc: Incident, dome) -> str:
    L: List[str] = []
    L.append(BAR)
    L.append("INCIDENT %s | %s | SEVERITY %.1f/10 (%s)" % (inc.id, inc.threat_class, inc.severity, severity_label(inc.severity)))
    L.append(BAR)
    # ---- TELEMETRY SUMMARY
    L.append("[TELEMETRY SUMMARY]")
    L.append("  Window            : %s -> %s (%.0fs)" % (_fmt_t(inc.first_ts), _fmt_t(inc.last_ts), inc.last_ts - inc.first_ts))
    L.append("  Alerts correlated : %d   Detectors: %s" % (len(inc.alerts), ", ".join(sorted({a.detector for a in inc.alerts}))))
    L.append("  Assets involved   : %s" % ", ".join(inc.assets))
    L.append("  Sectors           : %s" % ", ".join(inc.sectors))
    for a in inc.alerts[:6]:
        L.append("    %s [%s] %s" % (_fmt_t(a.ts), a.phase, a.evidence))
    if len(inc.alerts) > 6:
        L.append("    ... %d further alerts in alerts.json" % (len(inc.alerts) - 6))
    # ---- THREAT CLASSIFICATION
    L.append("")
    L.append("[THREAT CLASSIFICATION]")
    L.append("  Class / phase     : %s / %s" % (inc.threat_class, inc.phase))
    L.append("  Confidence        : %.2f" % inc.confidence)
    d = inc.severity_detail
    L.append("  Severity model    : base %.1f x sector %.2f x conf-factor %.2f + blast %.2f + phase %.1f = %.2f -> %.1f"
             % (d["base"], d["sector_weight"], d["confidence_factor"], d["blast_bonus"], d["phase_bonus"], d["raw"], inc.severity))
    b = inc.blast_radius
    L.append("  Blast radius      : %d assets within 2 hops; sectors: %s" % (b["assets_in_reach"], ", ".join(b["sectors_in_reach"])))
    if b["life_critical_exposed"]:
        L.append("  LIFE-CRITICAL     : exposed -> %s" % ", ".join(b["life_critical_exposed"]))
    p = inc.prediction
    eta = "n/a" if p.get("eta_s") is None else "%.1fs" % p["eta_s"]
    L.append("  Predicted next    : %s (ETA %s; basis: %s)" % (p["next_phase"], eta, p["basis"]))
    L.append("  MITRE ATT&CK      :")
    for t in inc.mitre:
        L.append("    %-10s %s [%s]" % (t, mitre.name_of(t), mitre.tactic_of(t)))
    L.append("  Behavioural match : (generic archetype similarity - NOT actor attribution)")
    for r in inc.attribution:
        L.append("    %-52s Jaccard %.2f, coverage %.2f" % (r["archetype"], r["jaccard"], r["coverage"]))
    if inc.iocs:
        L.append("  Indicators        :")
        for k, v in inc.iocs.items():
            if v:
                L.append("    %-12s %s" % (k, ", ".join(v[:6])))
    if inc.campaign_id:
        L.append("  Campaign          : %s (strong indicator overlap)" % inc.campaign_id)
    # ---- INTERCEPTION ACTION
    L.append("")
    L.append("[INTERCEPTION ACTION]")
    if not inc.actions:
        L.append("  No automated action planned for this incident.")
    for a in inc.actions:
        flag = "  *** HITL REQUIRED ***" if a.requires_hitl else ""
        L.append("  %s %-14s %s%s" % (a.id, a.kind, a.target, flag))
        L.append("      %s" % a.description)
        L.append("      status=%s disruption=%s effective=%s" % (
            a.status, a.disruption, "-" if a.ts_executed is None else _fmt_t(a.ts_executed)))
        if a.requires_hitl:
            L.append("      HITL REASON: %s" % a.hitl_reason)
            L.append("      Dependent services at risk: %s" % ", ".join(a.collateral))
        for plat, txt in a.artifacts.items():
            first = txt.split("\n")[0]
            L.append("      [%s] %s" % (plat, first[:120]))
    # ---- NETWORK IMMUNIZATION
    L.append("")
    L.append("[NETWORK IMMUNIZATION]")
    imms = [i for i in dome.immunizations if i["incident"] == inc.id]
    if not imms:
        L.append("  No signatures generated yet (incident below immunization phase).")
    for im in imms[:1]:
        for h in im["heuristics"]:
            L.append("  Heuristic : %s" % h)
        for r in im["suricata_rules"]:
            L.append("  Suricata  : %s" % r)
        if im["fresh_ips_distributed"]:
            L.append("  IOC push  : %s distributed to all %d sectors" % (", ".join(im["fresh_ips_distributed"]), len(dome.topo.sectors())))
    L.append("")
    return "\n".join(L)


def render_all(dome, metrics: Dict[str, Any]) -> str:
    out: List[str] = []
    out.append("CYBER DOME - THREAT ASSESSMENT REPORT (SIMULATION)")
    out.append("Events processed: %d | Alerts: %d | Incidents: %d | Campaigns: %d" % (
        metrics["events_total"], metrics["alerts_total"], len(dome.incidents), len(dome.campaigns)))
    out.append("")
    for c in dome.campaigns:
        out.append("CAMPAIGN %s: %s | sectors: %s | confidence %.2f" % (c["id"], "+".join(c["incidents"]), ", ".join(c["sectors"]), c["confidence"]))
        for ln in c["links"]:
            out.append("   strong link %s<->%s via %s" % (ln["a"], ln["b"], ", ".join(ln["shared"])))
        for asc in c["associations"]:
            out.append("   weak association %s via %s (same /24 only - not merged)" % (" <-> ".join(asc["between"]), ", ".join(asc["shared"])))
    out.append("")
    for inc in dome.incidents:
        out.append(render_incident(inc, dome))
    if dome.hitl_queue:
        out.append(BAR)
        out.append("HITL COMMAND AUTHORIZATION QUEUE")
        out.append(BAR)
        for a in dome.hitl_queue:
            out.append("  %s %s %s -> awaiting operator. %s" % (a.id, a.kind, a.target, a.hitl_reason))
    return "\n".join(out)
