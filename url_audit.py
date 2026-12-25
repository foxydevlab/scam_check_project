#!/usr/bin/env python3
"""
url_audit.py — Tor-Routed URL Security, Header & Phishing Heuristic Auditor
Standalone CLI & importable module for inspecting links safely over Tor SOCKS5h.
"""

import json
import os
import re
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

try:
    import requests
except ImportError:
    print("Error: 'requests' with SOCKS support is required. Install via: pip install 'requests[socks]'")
    sys.exit(1)

PROJECT_ROOT = Path(__file__).resolve().parent
CONFIG_PATH = PROJECT_ROOT / "config.json"


def load_config() -> dict:
    if CONFIG_PATH.is_file():
        try:
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
    return {}


_CFG = load_config()
TOR_HOST = str(_CFG.get("tor_host", "127.0.0.1")).strip() or "127.0.0.1"
TOR_PORTS = _CFG.get("tor_ports", [9050, 9150])
_RAW_OUT = str(_CFG.get("output_dir", "output")).strip() or "output"
OUTPUT_DIR = Path(_RAW_OUT).expanduser() if Path(_RAW_OUT).is_absolute() else (PROJECT_ROOT / _RAW_OUT)

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".icu",
    ".buzz", ".work", ".click", ".link", ".zip", ".mov",
}

SENSITIVE_KEYWORDS = (
    "login", "signin", "verify", "wallet", "seed", "mnemonic",
    "passphrase", "recovery", "password", "auth", "2fa", "otp",
)

BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
    "Accept-Encoding": "gzip, deflate",
    "Connection": "close",
}


def detect_tor_socks_port(host: str = TOR_HOST, ports: Optional[List[int]] = None) -> Optional[int]:
    """Returns the first active local Tor SOCKS5 port (9050 system daemon or 9150 Tor Browser)."""
    for port in (ports or TOR_PORTS):
        try:
            with socket.create_connection((host, int(port)), timeout=1.2):
                return int(port)
        except OSError:
            continue
    return None


def make_tor_session(socks_port: int) -> requests.Session:
    """Creates a hardened requests.Session routed exclusively via socks5h (remote DNS)."""
    session = requests.Session()
    proxy_url = f"socks5h://{TOR_HOST}:{socks_port}"
    session.proxies = {"http": proxy_url, "https": proxy_url}
    session.headers.update(BROWSER_HEADERS)
    session.trust_env = False
    return session


def normalize_url(raw_url: str) -> str:
    url = raw_url.strip()
    if not url:
        raise ValueError("Empty URL provided.")
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Unsupported or invalid URL: {raw_url}")
    return url


def fetch_tls_certificate_info(hostname: str, port: int = 443) -> Dict[str, str]:
    """Inspects TLS certificate metadata if direct port 443 handshake is reachable."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                subject = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                return {
                    "subject_cn": subject.get("commonName", "N/A"),
                    "issuer_o": issuer.get("organizationName", issuer.get("commonName", "N/A")),
                    "valid_from": cert.get("notBefore", "N/A"),
                    "valid_until": cert.get("notAfter", "N/A"),
                }
    except Exception as exc:
        return {"error": f"TLS direct check skipped/unavailable ({type(exc).__name__})"}


def analyze_url_heuristics(original_url: str, final_url: str, redirect_chain: List[str], headers: Dict[str, str], html: str) -> Tuple[int, List[str]]:
    """Scores risk indicators (0 = clean, higher = suspicious) and returns human-readable findings."""
    score = 0
    findings: List[str] = []

    parsed_orig = urlparse(original_url)
    parsed_final = urlparse(final_url)
    host = (parsed_final.hostname or "").lower()

    if parsed_final.scheme != "https" and not host.endswith(".onion"):
        score += 25
        findings.append("[HIGH] Final destination uses unencrypted HTTP (no TLS).")

    if host.startswith("xn--") or ".xn--" in host:
        score += 30
        findings.append("[HIGH] Internationalized Punycode domain detected (possible homograph spoofing).")

    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        score += 25
        findings.append("[HIGH] Hostname is a raw IPv4 address rather than a registered domain.")

    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            score += 15
            findings.append(f"[MED] High-abuse TLD detected ({tld}).")
            break

    if parsed_orig.netloc.lower() != parsed_final.netloc.lower():
        score += 15
        findings.append(f"[MED] Cross-domain redirect: {parsed_orig.netloc} -> {parsed_final.netloc}")

    if len(redirect_chain) >= 3:
        score += 10
        findings.append(f"[LOW] Multiple redirects observed ({len(redirect_chain)} hops).")

    if "@" in original_url:
        score += 30
        findings.append("[HIGH] '@' symbol in URL (classic credential/host obfuscation trick).")

    # Check security headers
    sec_headers = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
    ]
    missing = [h for h in sec_headers if h.lower() not in {k.lower() for k in headers.keys()}]
    if len(missing) >= 3:
        score += 10
        findings.append(f"[LOW] Missing standard security headers: {', '.join(missing)}")

    # HTML / Form inspection
    lower_html = html.lower()
    password_inputs = len(re.findall(r'<input[^>]+type=["\']?password["\']?', lower_html))
    forms = re.findall(r'<form[^>]*action=["\']([^"\']+)["\']', lower_html)
    external_form_posts = []
    for action in forms:
        target = urljoin(final_url, action)
        target_host = (urlparse(target).hostname or "").lower()
        if target_host and target_host != host:
            external_form_posts.append(target_host)

    if external_form_posts:
        score += 35
        findings.append(f"[CRITICAL] HTML form submits data to external domain(s): {', '.join(set(external_form_posts))}")

    if password_inputs > 0 and parsed_final.scheme != "https":
        score += 35
        findings.append("[CRITICAL] Password input field served over unencrypted HTTP!")

    matched_kw = [kw for kw in SENSITIVE_KEYWORDS if kw in lower_html]
    if len(matched_kw) >= 3 and password_inputs > 0:
        score += 15
        findings.append(f"[MED] Credential/wallet keywords present alongside login form: {', '.join(matched_kw[:6])}")

    if not findings:
        findings.append("[OK] No obvious phishing, redirect, or header red flags detected.")

    return min(score, 100), findings


def extract_page_title(html: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", html, flags=re.IGNORECASE | re.DOTALL)
    if not match:
        return "(No <title> tag)"
    cleaned = re.sub(r"\s+", " ", match.group(1)).strip()
    return cleaned[:120]


def sanitize_domain_slug(url: str) -> str:
    host = urlparse(url).hostname or "target"
    return re.sub(r"[^a-zA-Z0-9_-]+", "_", host).strip("_") or "target"


def audit_url(raw_url: str, save_files: bool = True, check_tls_direct: bool = False) -> Tuple[str, Optional[Path], Optional[Path]]:
    """
    Audits a single URL over Tor SOCKS5h and returns (report_text, report_path, html_path).
    """
    target_url = normalize_url(raw_url)
    socks_port = detect_tor_socks_port()
    if not socks_port:
        raise RuntimeError(
            f"No active Tor SOCKS5 proxy found on {TOR_HOST}:{TOR_PORTS}. "
            "Start Tor ('sudo systemctl start tor') or Tor Browser first."
        )

    session = make_tor_session(socks_port)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    response = session.get(target_url, timeout=25, allow_redirects=True)
    html_text = response.text or ""
    redirect_chain = [r.url for r in response.history] + [response.url]
    title = extract_page_title(html_text)
    score, findings = analyze_url_heuristics(
        target_url, response.url, redirect_chain, dict(response.headers), html_text
    )

    if score >= 50:
        verdict = "HIGH RISK / SUSPICIOUS"
    elif score >= 20:
        verdict = "MODERATE CAUTION"
    else:
        verdict = "LOW RISK / CLEAN"

    lines = [
        "=" * 72,
        "TOR-ROUTED URL SECURITY & PHISHING AUDIT REPORT",
        "=" * 72,
        f"Timestamp      : {timestamp}",
        f"Tor SOCKS5     : {TOR_HOST}:{socks_port} (socks5h remote DNS)",
        f"Input URL      : {target_url}",
        f"Final URL      : {response.url}",
        f"HTTP Status    : {response.status_code} {response.reason}",
        f"Page Title     : {title}",
        f"Content Size   : {len(response.content)} bytes",
        f"Risk Score     : {score}/100  [{verdict}]",
        "-" * 72,
        "REDIRECT CHAIN:",
    ]
    for idx, hop in enumerate(redirect_chain, 1):
        lines.append(f"  {idx}. {hop}")

    lines.extend([
        "-" * 72,
        "HEURISTIC & CONTENT FINDINGS:",
    ])
    for item in findings:
        lines.append(f"  * {item}")

    lines.extend([
        "-" * 72,
        "RESPONSE HEADERS:",
    ])
    for k, v in response.headers.items():
        lines.append(f"  {k}: {v}")

    if check_tls_direct and urlparse(response.url).scheme == "https":
        host = urlparse(response.url).hostname or ""
        if host and not host.endswith(".onion"):
            tls_info = fetch_tls_certificate_info(host)
            lines.extend([
                "-" * 72,
                "DIRECT TLS CERTIFICATE CHECK (NON-TOR):",
            ])
            for k, v in tls_info.items():
                lines.append(f"  {k}: {v}")

    lines.append("=" * 72)
    report_text = "\n".join(lines) + "\n"

    report_path: Optional[Path] = None
    html_path: Optional[Path] = None
    if save_files:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        slug = sanitize_domain_slug(response.url)
        report_path = OUTPUT_DIR / f"audit_{slug}.txt"
        html_path = OUTPUT_DIR / f"fetched_{slug}.html"
        report_path.write_text(report_text, encoding="utf-8")
        html_path.write_text(html_text, encoding="utf-8")

    return report_text, report_path, html_path


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python3 url_audit.py <url> [--no-save] [--direct-tls]")
        return 1

    raw_url = sys.argv[1]
    save_files = "--no-save" not in sys.argv[2:]
    check_tls_direct = "--direct-tls" in sys.argv[2:]

    try:
        report, r_path, h_path = audit_url(raw_url, save_files=save_files, check_tls_direct=check_tls_direct)
        print(report)
        if r_path and h_path:
            print(f"Saved report : {r_path}")
            print(f"Saved HTML   : {h_path}")
        return 0
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
