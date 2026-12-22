# IOC Threat Intelligence Extractor & Log Correlator

[![CI](https://github.com/GenoJ83/ioc-threat-correlator/actions/workflows/ci.yml/badge.svg)](https://github.com/GenoJ83/ioc-threat-correlator/actions)
[![Release](https://img.shields.io/badge/release-v1.0.0-brightgreen)](https://github.com/GenoJ83/ioc-threat-correlator/releases/tag/v1.0.0)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20|%203.11%20|%203.12-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A **zero-dependency DFIR & SOC toolkit** for extracting, defanging, and correlating **Indicators of Compromise (IOCs)**—IPv4 addresses, domains, URLs, SHA-256/MD5 hashes, and CVEs—against structured JSON threat intelligence feeds, with **SARIF 2.1.0** export and CI alert gating.

---

## Architecture

```mermaid
flowchart LR
    Logs["Firewall / DNS / EDR Logs"] --> Refang["Refanger & Multi-IOC Extractor"]
    Feed["JSON Threat Intel Feed"] --> Index["ThreatCorrelator Index"]
    Refang & Index --> Match["Line-Level IOC Matcher"]
    Match --> Table["Defanged SOC Triage Table"]
    Match --> JSON["Structured JSON Hits"]
    Match --> SARIF["SARIF 2.1.0 Report"]
```

---

## Installation & Quickstart

```bash
git clone https://github.com/GenoJ83/ioc-threat-correlator.git
cd ioc-threat-correlator
pip install -e ".[dev]"

# Extract and defang all IOCs from a log file
python -m src.cli extract --input examples/sample_firewall.log --defang

# Correlate logs against a threat feed (exits 1 on hits)
python -m src.cli match --feed examples/threat_feed.json --log examples/sample_firewall.log

# Export SARIF 2.1.0 report
python -m src.cli match --feed examples/threat_feed.json --log examples/sample_firewall.log --format sarif
```

## Captured Correlation Output (`examples/sample_firewall.log`, exit code `1`)

```text
IOC Threat Correlation (examples/sample_firewall.log vs examples/threat_feed.json)
  [CRITICAL] ipv4    198[.]51[.]100[.]99                  line=2   campaign=Botnet-Scanner-A
  [HIGH    ] domains beacon[.]malicious[.]example         line=3   campaign=DNS-C2-Lab
  [HIGH    ] sha256  e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 line=4   campaign=Dropper-Hash-Lab
  [CRITICAL] cves    CVE-2024-3094                        line=4   campaign=SupplyChain-Watch
```

## Supported Indicator Families

| Family | Extraction Details | Defanging |
|---|---|---|
| `ipv4` | Strict `ipaddress.IPv4Address` validation | `198[.]51[.]100[.]99` |
| `domains` | Handles both raw & defanged (`[.]`) FQDNs | `beacon[.]malicious[.]example` |
| `urls` | `http://`, `https://`, `hxxp://`, `hxxps://` | `hxxps://...` |
| `sha256` / `md5` | Hex length isolation (MD5 excludes SHA-256 substrings) | Preserved verbatim |
| `cves` | `CVE-YYYY-NNNN+` normalized uppercase | Preserved verbatim |

## Testing & CI Quality Gates

```bash
ruff check src/ tests/
mypy src/
PYTHONPATH=. pytest --cov=src --cov-report=term-missing --cov-fail-under=85 tests/
```

## Contributing & Security

- [CONTRIBUTING.md](CONTRIBUTING.md) | [SECURITY.md](SECURITY.md) | [MIT License](LICENSE)

---

## Enterprise SIEM, ATT&CK & Policy Governance Modules

In addition to the core CLI, `ioc-threat-correlator` ships composable defensive modules under `src/`:

- **`src/siem/`**: Elastic Common Schema (`ECS 8.11`), RFC 5424 structured syslog (`format_rfc5424`), and sliding-window `AlertDeduplicator` to suppress scan storms.
- **`src/threat_intel/`**: IPv4/IPv6 `CidrAllowlist`, `classify_ip_scope()`, **MITRE ATT&CK Navigator v4.5** layer JSON generator (`build_attack_layer`), and `CompositeRiskScorer` (`P1`–`P4` SLA routing).
- **`src/policy/`**: Time-bounded auditable `WaiverRegistry` and SHA-256 `BaselineDiffGate` for failing CI only on net-new regressions.
- **`src/remediation/`**: Domain incident-response playbooks (`lookup_playbook`, `render_markdown_brief`).
- **`docs/`**: [STRIDE Threat Model](docs/THREAT_MODEL.md), [ADRs](docs/adr/ADR-001-zero-dependency-architecture.md), and [CHANGELOG.md](CHANGELOG.md).
