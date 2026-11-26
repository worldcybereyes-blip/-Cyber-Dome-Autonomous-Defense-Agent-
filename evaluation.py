"""Honest evaluation against the simulator's hidden ground truth.

Definitions (stated so the numbers can be audited):
  * true-positive alert  : alert raised while processing an attack-labelled event
  * false-positive alert : alert raised on a benign-labelled event with NO attack activity on the
                           same asset in the preceding 60 s
  * coincident alert     : benign trigger event while an attack was already active on that asset;
                           counted as true positive (the alert is correct) but reported separately
  * scenario detected    : >=1 true-positive alert whose scenario label matches
  * time-to-detect       : first matching alert ts - scenario start (start = first
                           labelled attack event of that scenario, incl. precursors)
  * collateral           : benign events the installed controls would have blocked

Because the traffic is synthetic and the detectors were written alongside the
generator, recall here is an upper bound, NOT a real-world accuracy claim.
"""
from __future__ import annotations

from typing import Any, Dict

COINCIDENCE_WINDOW_S = 60.0


def evaluate(dome, starts: Dict[str, int]) -> Dict[str, Any]:
    scen_first_event: Dict[str, float] = {}
    scen_events: Dict[str, int] = {}
    for e in dome.truth_events:
        scen_first_event[e["scn"]] = min(e["ts"], scen_first_event.get(e["scn"], 1e18))
        scen_events[e["scn"]] = scen_events.get(e["scn"], 0) + 1
    attack_by_asset: Dict[str, list] = {}
    for e in dome.truth_events:
        attack_by_asset.setdefault(e["asset"], []).append(e["ts"])
    tp = fp = coincident = 0
    first_alert: Dict[str, float] = {}
    alerts_by_scn: Dict[str, int] = {}
    fp_list = []
    for al in dome.alerts:
        gt, scn = dome.alert_truth[al.id]
        if gt:
            tp += 1
            alerts_by_scn[scn] = alerts_by_scn.get(scn, 0) + 1
            first_alert[scn] = min(al.ts, first_alert.get(scn, 1e18))
        elif any(0 <= al.ts - t <= COINCIDENCE_WINDOW_S for t in attack_by_asset.get(al.asset, [])):
            # Benign event that happened to complete a threshold while an attack was already
            # active on the same asset: the alert is correct, only its trigger event is benign.
            coincident += 1
            tp += 1
        else:
            fp += 1
            fp_list.append({"id": al.id, "ts": al.ts, "evidence": al.evidence})
    scenarios: Dict[str, Any] = {}
    for scn, t0 in scen_first_event.items():
        det = scn in first_alert
        scenarios[scn] = {
            "attack_events": scen_events[scn],
            "detected": det,
            "alerts": alerts_by_scn.get(scn, 0),
            "start_ts": t0,
            "first_alert_ts": first_alert.get(scn),
            "time_to_detect_s": round(first_alert[scn] - t0, 1) if det else None,
        }
    n_attack_scen = len(scenarios)
    detected = sum(1 for s in scenarios.values() if s["detected"])
    autonomous = [a for a in dome.actions if a.status == "EXECUTED"]
    hitl = [a for a in dome.actions if a.requires_hitl]
    return {
        "events_total": dome.total_events,
        "alerts_total": len(dome.alerts),
        "true_positive_alerts": tp,
        "of_which_benign_trigger_during_active_attack": coincident,
        "false_positive_alerts": fp,
        "alert_precision": round(tp / float(tp + fp), 3) if (tp + fp) else None,
        "scenario_recall": round(detected / float(n_attack_scen), 3) if n_attack_scen else None,
        "scenarios_detected": detected,
        "scenarios_total": n_attack_scen,
        "scenarios": scenarios,
        "false_positives": fp_list,
        "attack_events_blocked_after_action": dome.blocked_attack,
        "benign_events_blocked_collateral": dome.blocked_benign,
        "benign_events_from_quarantined_hosts": dome.quarantined_benign,
        "attacker_spread_events_prevented": dome.spread_prevented,
        "actions_total": len(dome.actions),
        "actions_autonomous": len(autonomous),
        "actions_hitl": len(hitl),
        "actions_deferred": sum(1 for a in dome.actions if a.status == "DEFERRED_LOW_CONFIDENCE"),
        "life_critical_hitl": sum(1 for a in hitl if "life-critical" in a.hitl_reason),
    }
