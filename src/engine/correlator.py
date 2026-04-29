"""Threat intelligence feed correlator with SARIF 2.1.0 and defanged Markdown reporting."""
from __future__ import annotations

import json
import pathlib
from dataclasses import asdict, dataclass
from typing import Any

from src.core.extractor import defang, extract_iocs


@dataclass(frozen=True)
class IocHit:
    ioc_type: str
    indicator: str
    defanged: str
    severity: str
    campaign: str
    line_number: int
    excerpt: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ThreatCorrelator:
    def __init__(self, feed_entries: list[dict[str, Any]]) -> None:
        self.index: dict[tuple[str, str], dict[str, Any]] = {}
        for entry in feed_entries:
            k_type = str(entry["type"]).lower()
            k_val = str(entry["value"]).lower() if k_type != "cves" else str(entry["value"]).upper()
            self.index[(k_type, k_val)] = entry

    @classmethod
    def from_feed_file(cls, path: str | pathlib.Path) -> ThreatCorrelator:
        data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        return cls(list(data.get("indicators", [])))

    def correlate_log(self, log_text: str) -> list[IocHit]:
        hits: list[IocHit] = []
        for idx, line in enumerate(log_text.splitlines(), start=1):
            if not line.strip():
                continue
            found = extract_iocs(line)
            for ioc_type, values in found.items():
                for val in values:
                    lookup = val.upper() if ioc_type == "cves" else val.lower()
                    meta = self.index.get((ioc_type, lookup))
                    if meta:
                        hits.append(IocHit(
                            ioc_type=ioc_type,
                            indicator=val,
                            defanged=defang(val) if ioc_type in ("ipv4", "domains", "urls") else val,
                            severity=str(meta.get("severity", "HIGH")).upper(),
                            campaign=str(meta.get("campaign", "Unknown")),
                            line_number=idx,
                            excerpt=line.strip()[:140],
                        ))
        return hits

    @staticmethod
    def to_sarif(hits: list[IocHit], target_file: str) -> dict[str, Any]:
        lvl = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "ioc-threat-correlator", "version": "1.0.0"}},
                    "results": [
                        {
                            "ruleId": f"IOC-{h.ioc_type.upper()}",
                            "level": lvl.get(h.severity, "warning"),
                            "message": {"text": f"Matched {h.ioc_type} indicator {h.defanged} (campaign={h.campaign})"},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": target_file}, "region": {"startLine": h.line_number}}}],
                        }
                        for h in hits
                    ],
                }
            ],
        }
