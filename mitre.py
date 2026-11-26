"""MITRE ATT&CK (Enterprise + ICS) lookup used for TTP mapping and attribution.

IMPORTANT: the technique mappings are analyst heuristics. Verify them against
the current ATT&CK release before using them operationally.

Actor "archetypes" below are GENERIC behavioural profiles, not claims about any
real-world group or state. Attribution in this project means "which behaviour
profile does the observed TTP set most resemble", expressed as a Jaccard score.
"""
from __future__ import annotations

from typing import Dict, List, Tuple

# id -> (name, tactic)
TECHNIQUES: Dict[str, Tuple[str, str]] = {
    "T1595": ("Active Scanning", "Reconnaissance"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1204.002": ("User Execution: Malicious File", "Execution"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "Execution"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
    "T1003.001": ("OS Credential Dumping: LSASS Memory", "Credential Access"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1550.002": ("Use Alternate Authentication Material: Pass the Hash", "Lateral Movement"),
    "T1569.002": ("System Services: Service Execution", "Execution"),
    "T1021.002": ("Remote Services: SMB/Windows Admin Shares", "Lateral Movement"),
    "T1071.001": ("Application Layer Protocol: Web Protocols", "Command and Control"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1485": ("Data Destruction", "Impact"),
    "T1561.002": ("Disk Wipe: Disk Structure Wipe", "Impact"),
    "T1490": ("Inhibit System Recovery", "Impact"),
    "T1070.001": ("Indicator Removal: Clear Windows Event Logs", "Defense Evasion"),
    "T1498": ("Network Denial of Service", "Impact"),
    "T1498.001": ("Network DoS: Direct Network Flood", "Impact"),
    # ATT&CK for ICS
    "T0855": ("Unauthorized Command Message (ICS)", "Impair Process Control"),
    "T0843": ("Program Download (ICS)", "Lateral Movement (ICS)"),
    "T0801": ("Monitor Process State (ICS)", "Collection (ICS)"),
    "T0831": ("Manipulation of Control (ICS)", "Impact (ICS)"),
}

# Generic behavioural archetypes (technique sets).
ARCHETYPES: Dict[str, List[str]] = {
    "Persistent espionage / pre-positioning archetype": [
        "T1204.002", "T1059.001", "T1027", "T1003.001", "T1550.002",
        "T1569.002", "T1071.001", "T1041", "T1110",
    ],
    "Destructive wiper archetype": [
        "T1490", "T1485", "T1561.002", "T1070.001", "T1021.002",
    ],
    "Volumetric disruption (DDoS) archetype": [
        "T1498", "T1498.001", "T1595", "T1046",
    ],
    "ICS manipulation archetype": [
        "T0855", "T0843", "T0801", "T0831", "T1021.002",
    ],
}


def name_of(tid: str) -> str:
    return TECHNIQUES.get(tid, ("Unknown technique", "?"))[0]


def tactic_of(tid: str) -> str:
    return TECHNIQUES.get(tid, ("Unknown technique", "?"))[1]


def jaccard(a, b) -> float:
    a, b = set(a), set(b)
    if not a or not b:
        return 0.0
    return len(a & b) / float(len(a | b))


def attribute(techniques) -> List[Dict[str, object]]:
    """Rank archetypes by Jaccard similarity to the observed technique set."""
    techniques = set(techniques)
    ranked = []
    for name, profile in ARCHETYPES.items():
        score = jaccard(techniques, profile)
        # Overlap fraction of the OBSERVED set explained by the archetype
        cover = len(techniques & set(profile)) / float(len(techniques)) if techniques else 0.0
        ranked.append({"archetype": name, "jaccard": round(score, 3), "coverage": round(cover, 3)})
    ranked.sort(key=lambda r: (r["jaccard"], r["coverage"]), reverse=True)
    return ranked
