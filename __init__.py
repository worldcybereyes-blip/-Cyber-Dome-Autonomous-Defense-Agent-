"""Cyber Dome Autonomous Defense Agent.

A simulation-grade, stdlib-only reference implementation of an autonomous
national cyber-defense pipeline: telemetry -> detection -> triage/attribution
-> countermeasures (with human-in-the-loop gating) -> systemic immunization.

SAFETY: this package never touches real networks or hosts. All countermeasures
are rendered as reviewable artifacts and applied to an in-memory simulated
network state only.
"""

__version__ = "1.0.0"
