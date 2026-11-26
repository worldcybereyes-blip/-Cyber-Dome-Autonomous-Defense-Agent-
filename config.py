"""Static configuration and tunable priors for Cyber Dome.

Every number in this file is a documented, tunable prior - not a measured
real-world constant. Change them to calibrate the system to your own data.
"""
from __future__ import annotations

import ipaddress

# ---------------------------------------------------------------- severity --
# Sector criticality multiplier (national-impact weighting).
SECTOR_WEIGHT = {
    "energy": 1.00,
    "healthcare": 1.00,
    "emergency": 1.00,
    "water": 0.95,
    "defense": 0.95,
    "telecom": 0.90,
    "finance": 0.85,
    "government": 0.80,
}

# Base severity of a threat class if fully realised (1-10 scale).
THREAT_BASE_SEVERITY = {
    "ICS_INTRUSION": 9.0,
    "WIPER": 8.0,
    "APT_LATERAL": 7.0,
    "DDOS": 6.0,
    "RECON": 3.0,
}

# Ordered kill-chain phases used by every detector.
PHASES = [
    "reconnaissance",
    "delivery",
    "exploitation",
    "credential_access",
    "c2",
    "lateral_movement",
    "exfiltration",
    "pre_impact",
    "impact",
]

# Urgency bonus added to severity by how far the intrusion has progressed.
PHASE_BONUS = {
    "reconnaissance": 0.0,
    "delivery": 0.2,
    "exploitation": 0.4,
    "credential_access": 0.6,
    "c2": 0.6,
    "lateral_movement": 0.8,
    "exfiltration": 0.9,
    "pre_impact": 1.0,
    "impact": 1.0,
}

# ------------------------------------------------------------- autonomy ----
# Minimum incident confidence before the agent acts without a human.
AUTONOMY_CONFIDENCE = {"none": 0.60, "low": 0.70, "medium": 0.85}
# "high" disruption actions are never autonomous - always routed to HITL.

# Fraction of the remaining attack traffic that survives per-IP rate limiting + JS challenge.
# ASSUMPTION for the simulation, not a measured value. The RTBH effect is NOT assumed: it is
# derived from the observed source-prefix mix (traffic from blackholed prefixes is dropped).
WAF_RESIDUAL_FACTOR = 0.5
# Built-in Windows principals that must never be auto-disabled.
PROTECTED_PRINCIPALS = {"system", "local service", "network service", "administrator", "krbtgt", ""}

DETECT_TO_DECISION_S = 0.8   # modelled analysis + policy latency
ACTION_PUSH_S = 0.4          # modelled time to push one action to the enforcement point
HUMAN_APPROVAL_S = 45.0      # modelled operator latency when HITL is approved

# ------------------------------------------------------------ prediction ---
SERVICE_CAPACITY_RPS = {"FN-WEB-01": 8000.0, "HC-EHR-01": 3000.0}
# Prior time (seconds) from the current phase to physical/data impact.
ETA_PRIOR_S = {"WIPER": 25.0, "ICS_INTRUSION": 5.0, "APT_LATERAL": 120.0, "RECON": 60.0}

# ------------------------------------------------------- network hygiene ---
# External destinations that are known-good periodic beacons (vendor heartbeat).
ALLOWLIST_EXTERNAL_IPS = {"198.18.100.5"}

_INTERNAL_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]


def is_internal(ip: str) -> bool:
    """True for RFC1918 space only.

    Python marks the documentation ranges (192.0.2.0/24 etc.) as 'private',
    so ipaddress.is_private cannot be used to separate internal from external.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _INTERNAL_NETS)


def prefix24(ip: str) -> str:
    parts = ip.split(".")
    return ".".join(parts[:3]) + ".0/24" if len(parts) == 4 else ip


# Modbus/TCP function codes.
MODBUS_WRITE_FC = {5, 6, 15, 16, 22, 23}
MODBUS_READ_FC = {1, 2, 3, 4}
MODBUS_PROGRAM_FC = {90}      # vendor-specific program/firmware download (modelled)

# Authorised ICS sources per PLC (engineering policy).
ICS_WHITELIST = {
    "EN-PLC-01": {"10.10.2.21"},
    "EN-PLC-02": {"10.10.2.21"},
}

# Simulation defaults.
DEFAULT_SEED = 1337
DEFAULT_DURATION_S = 900
