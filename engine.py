"""Cyber Dome engine: telemetry -> detect -> triage -> countermeasure -> immunize."""
from __future__ import annotations

import heapq
from typing import Any, Dict, List, Optional, Tuple

from . import immunization
from .config import ACTION_PUSH_S, DETECT_TO_DECISION_S, HUMAN_APPROVAL_S, WAF_RESIDUAL_FACTOR
from .countermeasures import AutonomyGate, CountermeasurePlanner, SimulatedNetwork
from .detection import DetectionEngine
from .models import Action, Alert, Incident
from .topology import Topology
from .triage import IncidentManager, correlate

_GT_FIELDS = ("gt", "scn")


class CyberDome:
    def __init__(self, topo: Optional[Topology] = None, hitl_mode: str = "auto-approve",
                 simulate_effects: bool = True) -> None:
        # simulate_effects=False is REPLAY mode: real telemetry is never rewritten or dropped; detection,
        # triage and decisions still run, but enforcement is not fed back into the event stream.
        self.simulate_effects = simulate_effects
        self.topo = topo or Topology()
        self.detect = DetectionEngine(self.topo)
        self.mgr = IncidentManager(self.topo)
        self.net = SimulatedNetwork(self.topo)
        self.planner = CountermeasurePlanner(self.topo, self.net)
        self.gate = AutonomyGate(hitl_mode)
        self.alerts: List[Alert] = []
        self.alert_truth: Dict[str, Tuple[bool, str]] = {}
        self.actions: List[Action] = []
        self.immunizations: List[Dict[str, Any]] = []
        self.timeline: List[Dict[str, Any]] = []
        self.hitl_queue: List[Action] = []
        self._pending: List[Tuple[float, int, Action]] = []
        self._seq = 0
        self._immunized = set()
        self.truth_events: List[Dict[str, Any]] = []
        self.blocked_attack = 0
        self.blocked_benign = 0
        self.quarantined_benign = 0
        self.spread_prevented = 0
        self.total_events = 0
        self.rate_series: Dict[int, Dict[str, Any]] = {}
        self.file_samples: List[Tuple] = []

    # ---------------------------------------------------------------- helpers
    def _log(self, ts: float, kind: str, text: str, ref: str = "") -> None:
        self.timeline.append({"ts": round(ts, 2), "kind": kind, "text": text, "ref": ref})

    def _apply_due(self, ts: float) -> None:
        while self._pending and self._pending[0][0] <= ts:
            eff, _, act = heapq.heappop(self._pending)
            self.net.apply(act)
            act.ts_executed = round(eff, 2)
            self._log(eff, "ACTION_EFFECTIVE", f"{act.kind!s} {act.target!s} now enforced", act.id)

    def _schedule(self, act: Action, decision: str, ts: float) -> None:
        act.status = decision
        if decision in ("EXECUTED", "APPROVED"):
            eff = ts + DETECT_TO_DECISION_S + ACTION_PUSH_S + (HUMAN_APPROVAL_S if decision == "APPROVED" else 0.0)
            act.ts_executed = round(eff, 2)
            self._seq += 1
            heapq.heappush(self._pending, (eff, self._seq, act))
        if decision == "HELD_HITL":
            self.hitl_queue.append(act)

    def _model_mitigation(self, ev: Dict[str, Any]) -> Dict[str, Any]:
        """Model the effect of enforced DDoS controls on the observed flow (documented assumption)."""
        a = ev["asset"]
        if a not in self.net.rate_limited and not self.net.blackholed_prefixes:
            return ev
        fro = self.detect.detector("ddos_volumetric").frozen.get(a)
        if not fro:
            return ev
        out = dict(ev)
        base = fro["mean"]
        shares = ev.get("src_prefix_share") or {}
        if shares:
            uncovered = sum(v for k, v in shares.items() if k not in self.net.blackholed_prefixes)
        else:
            uncovered = 1.0
        residual = min(1.0, uncovered) * (WAF_RESIDUAL_FACTOR if a in self.net.rate_limited else 1.0)
        if out["rps"] > base:
            out["rps"] = round(base + (out["rps"] - base) * residual, 1)
            out["unique_src"] = int(fro["umean"] + (out["unique_src"] - fro["umean"]) * residual)
            out["syn_ratio"] = round(0.08 + (out["syn_ratio"] - 0.08) * residual, 3)
            out["_mitigated"] = True
        return out

    # ------------------------------------------------------------------ main
    def process_event(self, raw: Dict[str, Any]) -> None:
        ts = float(raw["ts"])
        self._apply_due(ts)
        ev = {k: v for k, v in raw.items() if k not in _GT_FIELDS}      # detectors never see labels
        gt, scn = bool(raw.get("gt")), str(raw.get("scn", "unknown"))
        self.total_events += 1
        blocked = self.simulate_effects and self.net.blocks_event(ev)
        if blocked:
            if gt:
                self.blocked_attack += 1
            elif ev["asset"] in self.net.isolated or ev.get("src_asset") in self.net.isolated:
                self.quarantined_benign += 1
            else:
                self.blocked_benign += 1
        if raw["event_type"] == "flow_agg" and raw["asset"] == "FN-WEB-01":
            if self.simulate_effects:
                ev = self._model_mitigation(ev)
            self.rate_series[int(ts)] = {"raw_rps": float(raw["rps"]), "rps": float(ev["rps"]),
                                         "mitigated": ev.get("_mitigated", False)}
        if raw["event_type"] == "file_activity":
            self.file_samples.append((ts, raw["asset"], float(raw["files_modified"]),
                                      float(raw["avg_entropy"]), gt))
        if gt:
            self.truth_events.append({"ts": ts, "scn": scn, "asset": raw["asset"], "type": raw["event_type"]})
        origin = ev.get("caused_by") or ev.get("src_asset")
        if blocked and gt and origin and origin in self.net.isolated:
            self.spread_prevented += 1
            return
        for al in self.detect.process(ev):
            self.alerts.append(al)
            self.alert_truth[al.id] = (gt, scn)
            self._handle_alert(al)

    def run(self, events: List[Dict[str, Any]]) -> "CyberDome":
        for e in events:
            self.process_event(e)
        if events:
            self._apply_due(float(events[-1]["ts"]) + 10000)
        self.finalize()
        return self

    def _handle_alert(self, al: Alert) -> None:
        inc, is_new = self.mgr.add(al)
        if is_new:
            self._log(al.ts, "INCIDENT_OPENED", "%s %s on %s (severity %.1f)" % (
                inc.id, inc.threat_class, al.asset, inc.severity), inc.id)
        self._log(al.ts, "ALERT", f"[{al.detector!s}] {al.evidence!s}", al.id)
        for act in self.planner.plan(inc, al.ts, al):
            decision = self.gate.decide(act, inc, al.ts)
            if act.id not in {a.id for a in self.actions}:
                self.actions.append(act)
            if decision == "DEFERRED_LOW_CONFIDENCE":
                act.status = decision
                self._log(al.ts, "ACTION_DEFERRED", "%s %s deferred (confidence %.2f below autonomy threshold)" % (
                    act.kind, act.target, inc.confidence), act.id)
                continue
            self._schedule(act, decision, al.ts)
            if decision == "HELD_HITL":
                self._log(al.ts, "HITL_REQUIRED", f"{act.kind!s} {act.target!s}: {act.hitl_reason!s}", act.id)
            elif decision == "DENIED":
                self._log(al.ts, "HITL_DENIED", f"{act.kind!s} {act.target!s} denied by operator", act.id)
            else:
                self._log(al.ts, "ACTION_SCHEDULED", f"{act.kind!s} {act.target!s} ({decision!s})", act.id)
        inc.actions = [a for a in self.actions if a.incident_id == inc.id]
        key = (inc.id, inc.phase)
        if inc.phase in ("impact", "pre_impact", "c2", "lateral_movement", "exfiltration") \
                and key not in self._immunized:
            self._immunized.add(key)
            imm = immunization.immunize(inc, self.detect.ctx, al.ts)
            self.immunizations.append(imm)
            if imm["fresh_ips_distributed"]:
                self._log(al.ts, "IMMUNIZED",
                          f"{inc.id!s} IOCs distributed to all sectors: {', '.join(imm['fresh_ips_distributed'])!s}",
                          inc.id)

    def finalize(self) -> None:
        incidents = list(self.mgr.incidents.values())
        self.campaigns = correlate(incidents)
        for c in self.campaigns:
            self._log(c["formed_ts"], "CAMPAIGN",
                      f"{c['id']!s} correlated {'+'.join(c['incidents'])!s} across {', '.join(c['sectors'])!s} "
                      f"({'strong' if c['weak_links'] == 0 else 'mixed'!s} links)", c["id"])
        self.timeline.sort(key=lambda r: r["ts"])
        self.incidents = sorted(incidents, key=lambda i: i.first_ts)

    def evaluate(self, starts: Dict[str, int]) -> Dict[str, Any]:
        from .evaluation import evaluate
        return evaluate(self, starts)
