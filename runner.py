"""High-level helpers shared by the CLI, the benchmark and the tests."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import assessment, immunization
from .engine import CyberDome
from .telemetry import DEFAULT_STARTS, generate_events, read_jsonl, write_jsonl
from .topology import Topology


def run_simulation(seed: int = 1337, duration: int = 900, scenarios=("ddos", "wiper", "apt", "scada"),
                   hitl_mode: str = "auto-approve", events: Optional[List[Dict[str, Any]]] = None,
                   simulate_effects: bool = True):
    topo = Topology()
    ev = events if events is not None else generate_events(topo, seed=seed, duration=duration, scenarios=scenarios)
    dome = CyberDome(topo, hitl_mode=hitl_mode, simulate_effects=simulate_effects).run(ev)
    return dome, dome.evaluate(DEFAULT_STARTS), ev


def _j(path: Path, obj: Any) -> None:
    with open(str(path), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True, default=str)
        fh.write("\n")


def _t(path: Path, text: str) -> None:
    with open(str(path), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text if text.endswith("\n") else text + "\n")


def write_outputs(dome: CyberDome, metrics: Dict[str, Any], events: List[Dict[str, Any]], out: Path) -> Dict[str, Path]:
    out.mkdir(parents=True, exist_ok=True)
    (out / "countermeasures").mkdir(exist_ok=True)
    (out / "immunization").mkdir(exist_ok=True)
    paths: Dict[str, Path] = {}
    write_jsonl(events, out / "telemetry_events.jsonl")
    paths["metrics"] = out / "metrics.json"
    _j(paths["metrics"], metrics)
    _j(out / "alerts.json", [a.to_dict() for a in dome.alerts])
    _j(out / "incidents.json", [i.to_dict() for i in dome.incidents])
    _j(out / "campaigns.json", dome.campaigns)
    _j(out / "actions.json", [a.to_dict() for a in dome.actions])
    paths["assessment"] = out / "threat_assessment.txt"
    _t(paths["assessment"], assessment.render_all(dome, metrics))
    tl = "\n".join("%8.2f  %-17s %s" % (r["ts"], r["kind"], r["text"]) for r in dome.timeline)
    _t(out / "timeline.txt", tl)
    for a in dome.actions:
        body = ["# %s  %s %s   status=%s  disruption=%s" % (a.id, a.kind, a.target, a.status, a.disruption),
                "# %s" % a.description,
                "# REVIEW BEFORE USE - this file is generated text and was never executed by Cyber Dome."]
        if a.requires_hitl:
            body.append("# *** HITL AUTHORIZATION REQUIRED: %s ***" % a.hitl_reason)
        for plat, txt in a.artifacts.items():
            body += ["", "## %s" % plat, txt]
        _t(out / "countermeasures" / ("%s_%s.txt" % (a.id, a.kind.lower())), "\n".join(body))
    for imm in dome.immunizations:
        base = out / "immunization" / ("%s_%s" % (imm["incident"], imm["threat_class"].lower()))
        _t(Path(str(base) + "_sigma.yml"), imm["sigma_rules"])
        _t(Path(str(base) + "_suricata.rules"), "\n".join(imm["suricata_rules"]) or "# no network IOCs")
    _t(out / "immunization" / "ioc_feed.json", immunization.render_ioc_feed(dome.immunizations))
    return paths
