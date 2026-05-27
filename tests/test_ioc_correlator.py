"""Comprehensive unit and CLI E2E tests for ioc-threat-correlator."""
from __future__ import annotations

import json
import subprocess
import sys

from src.core.extractor import defang, extract_iocs, refang
from src.engine.correlator import ThreatCorrelator


def test_extract_refang_and_defang():
    raw = "Connect hxxps://evil[.]example/p from 198.51.100.5 hash d41d8cd98f00b204e9800998ecf8427e CVE-2025-1234"
    iocs = extract_iocs(raw)
    assert iocs["ipv4"] == ["198.51.100.5"]
    assert iocs["md5"] == ["d41d8cd98f00b204e9800998ecf8427e"]
    assert iocs["cves"] == ["CVE-2025-1234"]
    assert iocs["urls"] == ["https://evil.example/p"]
    assert defang("https://evil.example/p") == "hxxps://evil[.]example/p"
    assert refang("hxxps://evil[.]example/p") == "https://evil.example/p"


def test_correlator_cli_extract_defang_and_match():
    p_def = subprocess.run([sys.executable, "-m", "src.cli", "defang", "http://198.51.100.99/a"], capture_output=True, text=True, check=True)
    assert p_def.stdout.strip() == "hxxp://198[.]51[.]100[.]99/a"

    p_ext = subprocess.run([sys.executable, "-m", "src.cli", "extract", "--input", "examples/sample_firewall.log", "--defang"], capture_output=True, text=True, check=True)
    extracted = json.loads(p_ext.stdout)
    assert "198[.]51[.]100[.]99" in extracted["ipv4"]

    p_match = subprocess.run(
        [sys.executable, "-m", "src.cli", "match", "--feed", "examples/threat_feed.json", "--log", "examples/sample_firewall.log", "--json"],
        capture_output=True, text=True,
    )
    assert p_match.returncode == 1
    assert json.loads(p_match.stdout)["hit_count"] == 4

    p_sarif = subprocess.run(
        [sys.executable, "-m", "src.cli", "match", "--feed", "examples/threat_feed.json", "--log", "examples/sample_firewall.log", "--format", "sarif"],
        capture_output=True, text=True,
    )
    assert p_sarif.returncode == 1
    assert json.loads(p_sarif.stdout)["version"] == "2.1.0"
    assert len(ThreatCorrelator.from_feed_file("examples/threat_feed.json").correlate_log("clean line")) == 0


def test_ioc_cli_inprocess_coverage(tmp_path):
    from src.cli import main as cli_main

    assert cli_main(["defang", "https://198.51.100.1/x"]) == 0
    assert cli_main(["extract", "--input", "examples/sample_firewall.log", "--defang"]) == 0
    assert cli_main(["match", "--feed", "examples/threat_feed.json", "--log", "examples/sample_firewall.log"]) == 1
    assert cli_main(["match", "--feed", "examples/threat_feed.json", "--log", "examples/sample_firewall.log", "--json"]) == 1
    assert cli_main(["match", "--feed", "examples/threat_feed.json", "--log", "examples/sample_firewall.log", "--format", "sarif"]) == 1
    clean = tmp_path / "clean.log"
    clean.write_text("no indicators here\n", encoding="utf-8")
    assert cli_main(["match", "--feed", "examples/threat_feed.json", "--log", str(clean)]) == 0
