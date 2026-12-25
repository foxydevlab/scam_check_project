#!/usr/bin/env python3
"""
tor_hub.py — Tor Privacy, URL Audit & Disposable Browser Control Hub
Provides an interactive terminal control center for:
  - Tor daemon & Tor Browser SOCKS5 verification + circuit renewal
  - Tor-routed URL security & phishing heuristic auditing (via url_audit.py)
  - Hardened disposable Falkon GUI sessions routed through Tor SOCKS5
  - Terminal text-browser sessions (w3m / links) routed via torsocks
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Optional

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import url_audit  # noqa: E402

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
TOR_CONTROL_PORT = int(_CFG.get("tor_control_port", 9051))
CUSTOM_FALKON_BIN = str(_CFG.get("falkon_bin", "")).strip()
CUSTOM_FALKON_LIB = str(_CFG.get("falkon_lib", "")).strip()


def resolve_falkon_binary() -> Optional[str]:
    if CUSTOM_FALKON_BIN and Path(CUSTOM_FALKON_BIN).is_file():
        return CUSTOM_FALKON_BIN
    return shutil.which("falkon")


def check_port(port: int, host: str = TOR_HOST) -> bool:
    try:
        with socket.create_connection((host, port), timeout=1.2):
            return True
    except OSError:
        return False


def get_active_tor_port() -> Optional[int]:
    return url_audit.detect_tor_socks_port(host=TOR_HOST)


def verify_tor_exit_ip() -> None:
    port = get_active_tor_port()
    if not port:
        print("\n[!] No active Tor SOCKS5 proxy detected (ports 9050 / 9150 closed).")
        print("    Start Tor daemon ('sudo systemctl start tor') or Tor Browser first.")
        return

    print(f"\n[*] Querying Tor Check API via {TOR_HOST}:{port} (socks5h)...")
    try:
        session = url_audit.make_tor_session(port)
        resp = session.get("https://torproject.org", timeout=20)
        data = resp.json()
        is_tor = data.get("IsTor", False)
        exit_ip = data.get("IP", "Unknown")
        status = "CONFIRMED TOR EXIT" if is_tor else "WARNING: NOT TOR"
        print(f"    Status  : {status}")
        print(f"    Exit IP : {exit_ip}")
    except Exception as exc:
        print(f"[!] Tor exit check failed: {exc}")


def renew_tor_circuit() -> None:
    """Requests a fresh Tor exit circuit via ControlPort 9051 or daemon reload."""
    if check_port(TOR_CONTROL_PORT):
        try:
            with socket.create_connection((TOR_HOST, TOR_CONTROL_PORT), timeout=3) as s:
                s.sendall(b'AUTHENTICATE ""\r\nSIGNAL NEWNYM\r\nQUIT\r\n')
                reply = s.recv(512).decode(errors="replace")
            if "250" in reply:
                print("\n[+] Tor circuit renewed via ControlPort (NEWNYM accepted).")
                return
        except Exception as exc:
            print(f"[!] ControlPort NEWNYM failed ({exc}), trying systemctl reload...")

    print("\n[*] Requesting Tor daemon reload (requires sudo privileges)...")
    res = subprocess.run(["sudo", "systemctl", "reload", "tor"], check=False)
    if res.returncode == 0:
        print("[+] Tor daemon reloaded cleanly.")
    else:
        print("[!] Could not reload Tor daemon. Ensure 'tor' service is running.")


def run_interactive_url_audit() -> None:
    raw_url = input("\nEnter URL to audit safely over Tor: ").strip()
    if not raw_url:
        print("Cancelled.")
        return
    try:
        report, r_path, h_path = url_audit.audit_url(raw_url, save_files=True, check_tls_direct=False)
        print("\n" + report)
        if r_path and h_path:
            print(f"Saved report : {r_path}")
            print(f"Saved HTML   : {h_path}")
    except Exception as exc:
        print(f"\n[ERROR] {exc}")


def launch_hardened_falkon(start_url: str = "https://torproject.org") -> None:
    """Launches a disposable, Tor-routed Falkon browser session in a temporary profile."""
    port = get_active_tor_port()
    if not port:
        print("\n[!] Cannot launch Tor browser session: no active Tor SOCKS5 proxy (9050/9150).")
        return

    falkon_bin = resolve_falkon_binary()
    if not falkon_bin:
        print("\n[!] 'falkon' is not installed (or set 'falkon_bin' in config.json).")
        return

    base_tmp = Path(tempfile.gettempdir()) / "tor_hub_sessions"
    base_tmp.mkdir(parents=True, exist_ok=True)
    session_dir = Path(tempfile.mkdtemp(prefix="falkon_", dir=str(base_tmp)))

    profile_name = "tor_disposable"
    profile_dir = session_dir / profile_name
    profile_dir.mkdir(parents=True, exist_ok=True)

    settings_ini = (
        "[Web-Browser-Settings]\n"
        "ProxyType=2\n"
        f"ProxyHost={TOR_HOST}\n"
        f"ProxyPort={port}\n"
        "ProxyDNS=true\n"
        "SaveHistory=false\n"
        "AllowLocalCache=false\n"
    )
    (profile_dir / "settings.ini").write_text(settings_ini, encoding="utf-8")

    env = os.environ.copy()
    if CUSTOM_FALKON_LIB and Path(CUSTOM_FALKON_LIB).is_dir():
        existing_ld = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = f"{CUSTOM_FALKON_LIB}:{existing_ld}" if existing_ld else CUSTOM_FALKON_LIB

    cmd = [
        falkon_bin,
        "--profile", profile_name,
        "--config-dir", str(session_dir),
        "--private-browsing",
        "--no-remote",
        start_url,
    ]

    print(f"\n[*] Launching disposable Tor-routed Falkon session ({TOR_HOST}:{port})...")
    print(f"    Temp profile: {session_dir} (auto-wiped when closed)")
    try:
        subprocess.run(cmd, env=env, check=False)
    finally:
        shutil.rmtree(session_dir, ignore_errors=True)
        print("[+] Disposable Falkon session closed and temporary profile wiped.")


def launch_text_browser(browser_bin: str) -> None:
    """Launches a terminal text browser (w3m or links) wrapped inside torsocks."""
    if not shutil.which("torsocks"):
        print("\n[!] 'torsocks' is not installed. Install it via your package manager first.")
        return
    if not shutil.which(browser_bin):
        print(f"\n[!] '{browser_bin}' is not installed. Install it via your package manager first.")
        return

    target = input(f"\nEnter URL to open in {browser_bin} (default: https://torproject.org): ").strip()
    if not target:
        target = "https://torproject.org"

    print(f"\n[*] Launching torsocks {browser_bin} {target} ...")
    subprocess.run(["torsocks", browser_bin, target], check=False)


def main_menu() -> None:
    while True:
        p9050 = "ACTIVE" if check_port(9050) else "closed"
        p9150 = "ACTIVE" if check_port(9150) else "closed"
        has_falkon = "[installed]" if resolve_falkon_binary() else "[not installed]"
        has_torsocks = bool(shutil.which("torsocks"))
        has_w3m = "[installed]" if (has_torsocks and shutil.which("w3m")) else "[requires torsocks + w3m]"
        has_links = "[installed]" if (has_torsocks and shutil.which("links")) else "[requires torsocks + links]"

        print("\n" + "=" * 68)
        print("  TOR PRIVACY & URL SECURITY AUDITOR HUB")
        print(f"  Tor Daemon (9050): {p9050}  |  Tor Browser (9150): {p9150}")
        print("=" * 68)
        print("  1. Verify Tor Exit IP & Anonymity Status")
        print("  2. Audit a Suspicious URL Safely Over Tor (url_audit.py)")
        print(f"  3. Launch Disposable Tor-Routed Falkon Browser {has_falkon}")
        print(f"  4. Launch Disposable Falkon -> Custom URL {has_falkon}")
        print("  5. Renew Tor Exit Circuit (NEWNYM / Reload)")
        print("  6. Start System Tor Service (sudo systemctl start tor)")
        print(f"  7. Launch Terminal Browser via Tor (w3m) {has_w3m}")
        print(f"  8. Launch Terminal Browser via Tor (links) {has_links}")
        print("  0. Exit")
        print("-" * 68)

        choice = input("Select option [0-8]: ").strip()
        if choice == "1":
            verify_tor_exit_ip()
        elif choice == "2":
            run_interactive_url_audit()
        elif choice == "3":
            launch_hardened_falkon("https://torproject.org")
        elif choice == "4":
            custom = input("\nEnter URL to open in disposable Tor Falkon: ").strip()
            if custom:
                launch_hardened_falkon(custom)
        elif choice == "5":
            renew_tor_circuit()
        elif choice == "6":
            subprocess.run(["sudo", "systemctl", "start", "tor"], check=False)
        elif choice == "7":
            launch_text_browser("w3m")
        elif choice == "8":
            launch_text_browser("links")
        elif choice == "0":
            print("Exiting Tor Hub.")
            break
        else:
            print("Invalid choice.")


if __name__ == "__main__":
    main_menu()
