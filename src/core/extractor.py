"""Indicator-of-Compromise (IOC) extraction and safe defang/refang utilities."""
from __future__ import annotations

import ipaddress
import re

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>]+", re.IGNORECASE)
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|xyz|top|info|dev|internal|example)\b", re.IGNORECASE)


def refang(text: str) -> str:
    """Restores defanged indicators (`hxxps://`, `[.]`) for matching."""
    out = re.sub(r"\bhxxps://", "https://", text, flags=re.IGNORECASE)
    out = re.sub(r"\bhxxp://", "http://", out, flags=re.IGNORECASE)
    return out.replace("[.]", ".").replace("(.)", ".")


def defang(indicator: str) -> str:
    """Safely defangs URLs, domains, and IPs for incident reports and ticketing systems."""
    out = re.sub(r"^https://", "hxxps://", indicator, flags=re.IGNORECASE)
    out = re.sub(r"^http://", "hxxp://", out, flags=re.IGNORECASE)
    return out.replace(".", "[.]")


def extract_iocs(text: str) -> dict[str, list[str]]:
    """Extracts deduplicated, sorted IOCs across 6 standard indicator families."""
    clean = refang(text)
    ips: set[str] = set()
    for cand in IPV4_RE.findall(clean):
        try:
            ipaddress.IPv4Address(cand)
            ips.add(cand)
        except ValueError:
            continue

    sha256s = {h.lower() for h in SHA256_RE.findall(clean)}
    # Exclude substrings of SHA-256 hashes from MD5 matches
    md5_source = SHA256_RE.sub(" ", clean)
    md5s = {h.lower() for h in MD5_RE.findall(md5_source)}
    urls = set(URL_RE.findall(clean))
    domains = {d.lower() for d in DOMAIN_RE.findall(clean)}
    cves = {c.upper() for c in CVE_RE.findall(clean)}

    return {
        "ipv4": sorted(ips),
        "domains": sorted(domains),
        "urls": sorted(urls),
        "sha256": sorted(sha256s),
        "md5": sorted(md5s),
        "cves": sorted(cves),
    }
