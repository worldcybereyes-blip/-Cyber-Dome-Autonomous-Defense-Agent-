 Cyber Dome - Autonomous Defense Agent

> A simulation-grade, national-scale autonomous cyber-defense architecture modeled on the operating concept of Israel's INCD / IDF cyber units: predictive interception, zero-trust automated containment, cross-sector telemetry correlation, and strict human-in-the-loop control over anything that could touch life-critical infrastructure.

![Python](https://img.shields.io/badge/python-3.8%2B-blue) ![Dependencies](https://img.shields.io/badge/core%20dependencies-none-brightgreen) ![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey) ![Tests](https://img.shields.io/badge/tests-28%20passing-success) ![Mode](https://img.shields.io/badge/mode-simulation%20only-orange)

Important: this is a simulation. It runs on synthetic telemetry, never touches a real network, and renders every countermeasure as reviewable text. Results demonstrate the architecture, not real-world detection accuracy.

 The 4-step response loop

| Step | Output header | What it does |
|---|---|---|
| 1. Triage & classification | `[THREAT CLASSIFICATION]` | Class, severity 1-10 (transparent formula), blast radius, predicted next phase |
| 2. Attribution & vector analysis | `[TELEMETRY SUMMARY]` | MITRE ATT&CK techniques, behavioural-archetype match (not actor attribution), campaign correlation |
| 3. Active countermeasures | `[INTERCEPTION ACTION]` | Firewall / WAF / BGP RTBH / host isolation / credential revocation as text, behind an autonomy + HITL gate |
| 4. Systemic immunization | `[NETWORK IMMUNIZATION]` | Sigma-style and Suricata-style rules, IOC feed, immune memory shared across all sectors |

Life-support and emergency infrastructure (e.g. hospital ICU gateway, emergency dispatch) are never acted on autonomously: those actions are held for human authorization.

 Quick start

Windows: install Python 3.8+ from python.org (tick "Add to PATH"), then double-click `run_demo.bat`.

Any platform:

```bash
python main.py demo          # full simulation, writes ./output
python main.py selftest      # environment check
python -m unittest discover -s tests   # 28 tests
```

No packages are needed for the core. For charts and the PDF report: `pip install -r requirements.txt` (matplotlib, reportlab), then `python tools/make_report.py`.

 What the default run produces

4,181 synthetic events across 23 assets / 8 sectors, four attack scenarios (APT lateral movement, volumetric DDoS, wiper malware, SCADA/ICS intrusion)
- 4/4 scenarios detected, 18 alerts, 0 false positives (30-seed benchmark: recall 1.0, 0 false alerts)
- 6 incidents, 2 correlated campaigns (shared C2 address; shared VPN client fingerprint)
- 12 actions: 10 autonomous, 2 human-approved; 224 attacker events blocked, 0 benign collateral
- Honest limit: the SCADA filter needed human approval (modelled at 45 s) and the attack lasted 24 s, so none of its ICS commands were prevented. That is what the HITL gate costs, and the report says so.

 Repository layout

```
main.py                    CLI (demo, generate, analyze, charts, selftest)
run_demo.bat / run_tests.bat / run_demo.sh
cyber_dome/                telemetry, detection, triage, mitre, countermeasures,
                           immunization, engine, evaluation, assessment
tests/                     28 tests
tools/                     benchmark, charts, DFD diagrams, PDF report builder
docs/                      Cyber_Dome_Project_Report.pdf (18+ pages, DFDs and charts)
output/                    sample run: assessment, timeline, metrics, countermeasures, charts
```

 Safety and limitations

- Synthetic data only; thresholds are tunable priors, not calibrated to any environment.
- Generated PowerShell / netsh / nftables / WAF / BGP artifacts are text and are not validated against live systems.
- Attribution is similarity to generic behavioural archetypes, never a claim about a real actor.
- Not security-audited; a research and teaching artifact, not an operational product.
- Tested on Linux with Python 3.11-3.13; Windows launchers were designed for compatibility but not run on a Windows machine here.

 License

MIT - see `LICENSE`.
