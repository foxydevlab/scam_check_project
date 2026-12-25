# Changelog

All notable changes to `scam_check_project` are documented in this file.

## [1.0.0] - 2026-12-25

### Added
- **Tor-Routed URL Security & Phishing Auditor (`url_audit.py`):** Fetches target pages strictly over Tor SOCKS5h (`127.0.0.1:9050` / `9150`), scores phishing/redirect/header red flags (`0–100`), and saves reports (`output/audit_<domain>.txt`) and raw HTML (`output/fetched_<domain>.html`).
- **Interactive Tor Privacy Hub (`tor_hub.py`):** Verifies Tor exit IP status, renews Tor circuits (`NEWNYM` / daemon reload), launches disposable auto-wiped Falkon browser sessions routed over Tor, and wraps `w3m` / `links` via `torsocks` with dynamic `[installed]` status indicators.
- **Configuration & Open-Source Packaging:** Added `config.example.json`, `requirements.txt`, `LICENSE` (MIT), `VERSION`, and `README.md`.
