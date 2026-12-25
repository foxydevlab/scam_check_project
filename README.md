# `scam_check_project` (v1.0.0)

**A Tor-routed URL security & phishing heuristic auditor paired with a disposable browser control hub for Linux.**

`scam_check_project` lets you inspect suspicious links, check HTTP redirect chains and HTML forms safely over Tor SOCKS5h (`127.0.0.1:9050` / `9150`) without exposing your real IP address or DNS queries, and launch isolated, auto-wiped browser sessions over Tor.
<img width="1176" height="694" alt="scam_check_20261225_232330" src="https://github.com/user-attachments/assets/3af9e52a-1496-4b8e-93c9-d4f3a74a9e3e" />

---

## Key Features

* **Tor-Routed URL Security & Phishing Auditor (`url_audit.py`):**
  * Routes all HTTP/HTTPS requests strictly through `socks5h://` (ensuring DNS resolution happens remotely over Tor rather than locally).
  * Evaluates URLs against phishing and security heuristics (`0–100` risk score): unencrypted HTTP, Punycode homograph domains, raw IPv4 hosts, high-abuse TLDs, cross-domain redirects, `@` URL obfuscation, missing security headers, external form POST targets, and credential/wallet keyword harvesting.
  * Saves structured audit reports (`output/audit_<domain>.txt`) and raw HTML snapshots (`output/fetched_<domain>.html`) for offline review.
* **Interactive Tor Privacy & Browser Control Hub (`tor_hub.py`):**
  * Displays live Tor port status (`9050` daemon / `9150` Tor Browser) and dynamically detects optional browser tools (`[installed]` vs. `[not installed]`).
  * Verifies active Tor exit IP status via Tor Check API.
  * Renews Tor exit circuits on demand via ControlPort `9051` (`SIGNAL NEWNYM`) or `systemctl reload tor`.
  * Launches disposable, private-browsing **Falkon** GUI sessions pre-configured for Tor SOCKS5 + remote DNS in a temporary profile directory that is automatically wiped upon exit.
  * Wraps terminal text browsers (**`w3m`** and **`links`**) inside `torsocks` for zero-JavaScript inspection.

---

## Project Structure

```text
scam_check_project/
├── tor_hub.py             # Interactive Tor control hub & disposable browser launcher
├── url_audit.py           # Standalone CLI & importable Tor URL security auditor
├── requirements.txt       # Python dependency (requests[socks])
├── config.example.json    # Optional Tor ports, output directory & Falkon path overrides
├── LICENSE                # MIT License
├── VERSION                # Current version (1.0.0)
├── CHANGELOG.md           # Release history
└── output/                # Auto-created audit reports & fetched HTML (git-ignored)
```

---

## Requirements

* **Python:** 3.10 or newer
* **Python Packages (`requirements.txt`):**
  * `requests[socks]` (HTTP client with `PySocks` for `socks5h://` support)
* **Core System Requirement:**
  * **Tor (`tor` daemon on port `9050` or Tor Browser on port `9150`):** Must be running locally before auditing URLs or launching Tor-routed browsers.
* **Optional External Tools (Dynamically Detected in `tor_hub.py`):**
  * **`falkon`:** Required only for Options 3 & 4 (disposable GUI browser sessions over Tor).
  * **`torsocks` + `w3m` or `links`:** Required only for Options 7 & 8 (terminal text-browser sessions over Tor).

---

## Installation

1. Clone the repository and enter the project directory:
   ```bash
   git clone <repository-url>
   cd scam_check_project
   ```

2. Create a virtual environment and install `requests[socks]`:
   ```bash
   python3 -m venv .venv
   .venv/bin/pip install -r requirements.txt
   ```

3. Ensure the Tor service is running:
   ```bash
   sudo systemctl start tor
   ```

---

## Usage

### 1. Interactive Control Hub (`tor_hub.py`)

```bash
.venv/bin/python tor_hub.py
```

#### Menu Options
1. **Verify Tor Exit IP & Anonymity Status**
2. **Audit a Suspicious URL Safely Over Tor (`url_audit.py`)**
3. **Launch Disposable Tor-Routed Falkon Browser** *(shown with `[installed]` status)*
4. **Launch Disposable Falkon -> Custom URL** *(shown with `[installed]` status)*
5. **Renew Tor Exit Circuit (`NEWNYM` / Reload)**
6. **Start System Tor Service (`sudo systemctl start tor`)**
7. **Launch Terminal Browser via Tor (`w3m`)** *(shown with `[installed]` status)*
8. **Launch Terminal Browser via Tor (`links`)** *(shown with `[installed]` status)*

### 2. Standalone CLI URL Auditor (`url_audit.py`)

```bash
# Audit a URL over Tor and save report + HTML into output/
.venv/bin/python url_audit.py https://example.com

# Print report to terminal only without saving files
.venv/bin/python url_audit.py https://example.com --no-save

# Include a direct (non-Tor) TLS certificate metadata check
.venv/bin/python url_audit.py https://example.com --direct-tls
```

---

## Optional Configuration (`config.json`)

To customize Tor ports, output directory, or custom binary paths (such as a portable Falkon build), copy `config.example.json` to `config.json` (which is ignored by Git):

```json
{
  "tor_host": "127.0.0.1",
  "tor_ports": [9050, 9150],
  "tor_control_port": 9051,
  "output_dir": "output",
  "falkon_bin": "",
  "falkon_lib": ""
}
```

---

## Disclaimer & License

* **Use at Your Own Risk:** This tool is provided for defensive URL inspection and privacy verification only. Always exercise caution when handling untrusted links or downloaded HTML files.
* **License:** Released under the [MIT License](LICENSE) — `Copyright (c) 2026 foxydevlab`.
