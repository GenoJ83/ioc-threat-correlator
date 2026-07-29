"""Elastic Common Schema (ECS 8.x) structured alert formatter for ioc-threat-correlator."""
from __future__ import annotations

import datetime
import json
from typing import Any


def to_ecs_event(
    rule_id: str,
    severity: str,
    message: str,
    entity: str,
    mitre_technique: str = "T1071",
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Formats a security alert into an ECS 8.x compliant JSON dictionary."""
    sev_score = {"LOW": 25, "MEDIUM": 50, "HIGH": 75, "CRITICAL": 95}.get(severity.upper(), 50)
    ts = timestamp or datetime.datetime.now(datetime.timezone.utc).isoformat()
    return {
        "@timestamp": ts,
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": "alert",
            "category": ["intrusion_detection"],
            "module": "ioc-threat-correlator",
            "dataset": "threat_intel_ioc",
            "severity": sev_score,
            "code": rule_id,
        },
        "rule": {"id": rule_id, "category": "threat_intel_ioc"},
        "threat": {"technique": {"id": [mitre_technique]}},
        "observer": {"product": "ioc-threat-correlator", "version": "1.0.0"},
        "labels": {"entity": entity, "severity_label": severity.upper()},
        "message": message,
    }


def render_ecs_ndjson(events: list[dict[str, Any]]) -> str:
    return "\n".join(json.dumps(ev, sort_keys=True) for ev in events) + ("\n" if events else "")
