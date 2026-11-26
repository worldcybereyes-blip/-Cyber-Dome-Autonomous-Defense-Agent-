"""Unit + integration tests. Standard library only:  python -m unittest discover -s tests -v"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cyber_dome import config, mitre
from cyber_dome.countermeasures import (AutonomyGate, block_ip_artifacts, revoke_creds_artifacts)
from cyber_dome.detection import DetectionEngine, Evidence
from cyber_dome.engine import CyberDome
from cyber_dome.models import Incident
from cyber_dome.runner import run_simulation
from cyber_dome.telemetry import DEFAULT_STARTS, generate_events, read_jsonl, write_jsonl
from cyber_dome.topology import Topology
from cyber_dome.triage import correlate


class TestFoundations(unittest.TestCase):
    def test_internal_vs_documentation_ranges(self):
        self.assertTrue(config.is_internal("10.20.1.10"))
        self.assertTrue(config.is_internal("192.168.5.5"))
        self.assertFalse(config.is_internal("203.0.113.77"))   # documentation range is EXTERNAL here
        self.assertFalse(config.is_internal("not-an-ip"))

    def test_noisy_or(self):
        ev = Evidence()
        self.assertAlmostEqual(ev.add("k", "a", 0.5), 0.5)
        self.assertAlmostEqual(ev.add("k", "b", 0.5), 0.75)
        self.assertIsNone(ev.add("k", "a", 0.5))               # same indicator never double counts

    def test_topology_dependencies(self):
        t = Topology()
        self.assertIn("HC-ICU-01", t.impacted_by_loss("EN-PLC-01"))
        self.assertIn("EM-DISP-01", t.impacted_by_loss("EN-PLC-02"))
        self.assertEqual(t.blast_radius("EN-PLC-01", 0), {"EN-PLC-01": 0})
        self.assertIn("EN-HMI-01", t.blast_radius("EN-WS-14", 1))

    def test_attribution_is_similarity_not_claim(self):
        r = mitre.attribute(["T1490", "T1485"])
        self.assertEqual(r[0]["archetype"], "Destructive wiper archetype")


class TestDetectionTraps(unittest.TestCase):
    """Benign look-alikes that a naive detector would flag."""

    @classmethod
    def setUpClass(cls):
        cls.dome, cls.m, cls.ev = run_simulation(scenarios=())    # benign traffic only

    def test_benign_only_has_zero_alerts(self):
        self.assertEqual(self.m["alerts_total"], 0, [a.evidence for a in self.dome.alerts])

    def test_backup_burst_low_entropy_not_wiper(self):
        trap = [e for e in self.ev if e["asset"] == "HC-EHR-01" and e["event_type"] == "file_activity"
                and e["files_modified"] > 100]
        self.assertTrue(trap, "trap events must exist for this test to mean anything")
        self.assertFalse([a for a in self.dome.alerts if a.asset == "HC-EHR-01"])

    def test_allowlisted_periodic_heartbeat_not_c2(self):
        hb = [e for e in self.ev if e.get("dst_ip") == "198.18.100.5"]
        self.assertGreater(len(hb), 20)
        self.assertFalse([a for a in self.dome.alerts if a.threat_class == "APT_LATERAL"])

    def test_vssadmin_list_not_wiper(self):
        lst = [e for e in self.ev if "list shadows" in str(e.get("cmdline", ""))]
        self.assertTrue(lst)
        self.assertFalse([a for a in self.dome.alerts if a.threat_class == "WIPER"])


class TestFullPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dome, cls.m, cls.ev = run_simulation()

    def test_all_scenarios_detected_no_false_positives(self):
        self.assertEqual(self.m["scenarios_detected"], 4)
        self.assertEqual(self.m["false_positive_alerts"], 0)

    def test_deterministic(self):
        _, m2, _ = run_simulation()
        a, b = dict(self.m), dict(m2)
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))

    def test_ground_truth_never_reaches_detectors(self):
        seen = []
        d = CyberDome()
        orig = d.detect.process
        d.detect.process = lambda ev: (seen.append(ev), orig(ev))[1]
        d.run(generate_events())
        self.assertTrue(seen)
        self.assertFalse([e for e in seen if "gt" in e or "scn" in e])

    def test_ddos_predicted_before_saturation(self):
        al = [a for a in self.dome.alerts if a.threat_class == "DDOS"][0]
        self.assertLess(al.data["rps"], 0.5 * al.data["capacity_rps"])
        peak = max(v["rps"] for v in self.dome.rate_series.values())
        self.assertLess(peak, 0.8 * 8000)                       # mitigation held the service

    def test_wiper_spread_contained(self):
        w = [i for i in self.dome.incidents if i.threat_class == "WIPER"][0]
        self.assertEqual(w.assets, ["GV-FS-01"])
        self.assertGreater(self.m["attacker_spread_events_prevented"], 0)

    def test_c2_ioc_learned_and_second_host_caught(self):
        self.assertTrue([a for a in self.dome.alerts if a.detector == "ioc_match"])

    def test_scada_authorised_source_still_detected(self):
        ics = [a for a in self.dome.alerts if a.threat_class == "ICS_INTRUSION"]
        self.assertTrue(ics)
        self.assertTrue(all("authorised" in a.evidence for a in ics))

    def test_weak_prefix_links_do_not_merge_campaigns(self):
        mk = lambda i, ips, pfx: Incident(id=i, threat_class="X", key=i, first_ts=1, last_ts=2, primary_asset="A",
                                          iocs={"ips": ips, "prefixes": pfx})
        a = mk("INC-A", ["198.51.100.23"], [])
        b = mk("INC-B", [], ["198.51.100.0/24"])
        self.assertEqual(correlate([a, b]), [])


class TestReplayMode(unittest.TestCase):
    def test_replay_mode_never_rewrites_telemetry(self):
        ev = generate_events()
        dome, m, _ = run_simulation(events=ev, simulate_effects=False)
        self.assertEqual(m["attacker_spread_events_prevented"], 0)
        self.assertTrue(all(abs(v["raw_rps"] - v["rps"]) < 1e-9 for v in dome.rate_series.values()))
        self.assertEqual(m["scenarios_detected"], 4)            # detection itself is unaffected

    def test_simulated_effects_reduce_attack_surface(self):
        ev = generate_events()
        _, sim, _ = run_simulation(events=ev, simulate_effects=True)
        _, rep, _ = run_simulation(events=ev, simulate_effects=False)
        self.assertGreater(sim["attacker_spread_events_prevented"], rep["attacker_spread_events_prevented"])
        self.assertLessEqual(sim["alerts_total"], rep["alerts_total"])


class TestSafetyInvariants(unittest.TestCase):
    def test_life_critical_never_autonomous_in_any_mode(self):
        for mode in ("auto-approve", "auto-deny", "pending"):
            dome, _, _ = run_simulation(hitl_mode=mode)
            for a in dome.actions:
                life = [c for c in a.collateral if dome.topo.assets[c].life_critical]
                if life or a.disruption == "high":
                    self.assertTrue(a.requires_hitl, a.id)
                    self.assertNotEqual(a.status, "EXECUTED", "%s %s" % (mode, a.id))

    def test_pending_mode_enforces_nothing_high_risk(self):
        dome, m, _ = run_simulation(hitl_mode="pending")
        self.assertEqual(len(dome.net.ics_filters), 0)
        self.assertEqual(len(dome.hitl_queue), 2)

    def test_auto_deny_mode_never_applies_hitl_actions(self):
        dome, _, _ = run_simulation(hitl_mode="auto-deny")
        self.assertEqual(len(dome.net.ics_filters), 0)
        self.assertTrue(all(a.status == "DENIED" for a in dome.actions if a.requires_hitl))

    def test_protected_accounts_never_revoked(self):
        dome, _, _ = run_simulation()
        self.assertNotIn("SYSTEM", dome.net.revoked_users)
        txt = revoke_creds_artifacts(["SYSTEM", "krbtgt", "ok.user", "bad;user"])["windows_powershell"]
        self.assertNotIn("SYSTEM", txt)
        self.assertNotIn("bad;user", txt)

    def test_artifact_generation_rejects_injection(self):
        art = block_ip_artifacts("1.2.3.4; rm -rf /", "x")
        self.assertTrue(all("rm -rf" not in v for v in art.values()))

    def test_bad_hitl_mode_rejected(self):
        with self.assertRaises(ValueError):
            AutonomyGate("yolo")

    def test_actions_only_touch_simulated_state(self):
        dome, _, _ = run_simulation()
        self.assertTrue(dome.net.blocked_ips)                   # simulated plane changed...
        import cyber_dome.countermeasures as cm
        src = Path(cm.__file__).read_text(encoding="utf-8")
        for forbidden in ("subprocess", "os.system", "socket"):
            self.assertNotIn("import " + forbidden, src)       # ...and nothing can reach a real host


class TestIO(unittest.TestCase):
    def test_jsonl_roundtrip_and_bom(self):
        ev = generate_events(duration=60, scenarios=())
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "e.jsonl"
            n = write_jsonl(ev, p)
            self.assertEqual(n, len(ev))
            raw = p.read_bytes()
            p.write_bytes(b"\xef\xbb\xbf" + raw)                # Windows Notepad adds a BOM
            self.assertEqual(len(read_jsonl(p)), len(ev))
            self.assertNotIn(b"\r\n", raw)                      # deterministic LF line endings

    def test_invalid_input_reports_line(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bad.jsonl"
            p.write_text('{"ts": 1, "event_type": "x", "asset": "A"}\nnot json\n', encoding="utf-8")
            with self.assertRaises(ValueError) as cm:
                read_jsonl(p)
            self.assertIn("line 2", str(cm.exception))

    def test_unknown_scenario_rejected(self):
        with self.assertRaises(ValueError):
            generate_events(scenarios=("nope",))


if __name__ == "__main__":
    unittest.main(verbosity=2)
