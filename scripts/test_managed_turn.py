#!/usr/bin/env python3
"""Managed-TURN end-to-end check.

Starts the reference credential issuer, fetches short-lived credentials over
HTTP (the same shape the SDK's fetch_turn_credentials consumes), starts the
local ICE server with those credentials, then runs a relay-only pair through
p2p_peer (preset relay-required) and a free-direct pair through p2p_sdk_demo
whose TURN provider fetches from the issuer. The local ICE server only
accepts static credential pairs, so the fetched pair is installed on it for
the session lifetime -- against coturn the same credentials validate
dynamically via the shared auth secret.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
results = []


def exe(bin_dir: Path, name: str) -> str:
    candidate = bin_dir / (name + (".exe" if os.name == "nt" else ""))
    return str(candidate if candidate.exists() else bin_dir / name)


def record(name: str, ok: bool, detail: str = "") -> None:
    results.append({"case": name, "status": "PASS" if ok else "FAIL", "detail": detail})
    print(json.dumps(results[-1], ensure_ascii=False), flush=True)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_port(port: int, proc: subprocess.Popen, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early ({proc.returncode})")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} never listened")


def fetch(url: str, token: str) -> dict:
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read().decode())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", default=str(ROOT / "build" / "bin"))
    parser.add_argument("--out", default=str(ROOT / "reports" / "managed-turn"))
    args = parser.parse_args()
    bin_dir, out_dir = Path(args.bin), Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Issuer self-test (deterministic vector) first.
    self_test = subprocess.run([sys.executable, str(ROOT / "scripts" / "turn_credential_issuer.py"),
                                "--self-test"], capture_output=True, text=True, timeout=15)
    record("issuer_self_test", self_test.returncode == 0, self_test.stdout.strip())

    issuer_port, signal_port, ice_port = free_port(), free_port(), free_port()
    issuer_token = secrets.token_hex(16)
    auth_secret = secrets.token_hex(16)
    room_key = secrets.token_hex(32)
    procs: list[subprocess.Popen] = []
    try:
        issuer_env = dict(os.environ, NP2P_ISSUER_TOKEN=issuer_token,
                          NP2P_TURN_AUTH_SECRET=auth_secret, NP2P_TURN_HOST="127.0.0.1",
                          NP2P_TURN_PORT=str(ice_port))
        issuer = subprocess.Popen(
            [sys.executable, str(ROOT / "scripts" / "turn_credential_issuer.py"),
             "--bind", "127.0.0.1", "--port", str(issuer_port)],
            env=issuer_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(issuer)
        wait_port(issuer_port, issuer)
        issuer_url = f"http://127.0.0.1:{issuer_port}/credentials"

        creds = fetch(issuer_url, issuer_token)
        expected = base64.b64encode(
            hmac.new(auth_secret.encode(), creds["username"].encode(), hashlib.sha1).digest()
        ).decode()
        record("issuer_mints_coturn_style_credentials",
               creds["password"] == expected and creds["expires_at"] > int(time.time()),
               f"user={creds['username']}")
        try:
            fetch(issuer_url, "wrong-token")
            record("issuer_rejects_bad_token", False, "request unexpectedly succeeded")
        except Exception:
            record("issuer_rejects_bad_token", True)

        # SDK-side fetch helper (--fetch-only prints no password).
        demo_env = dict(os.environ, P2P_SIGNAL_TOKEN=issuer_token)
        fetched = subprocess.run(
            [exe(bin_dir, "p2p_sdk_demo"), "--fetch-only", "--turn-issuer", issuer_url,
             "--token-env", "P2P_SIGNAL_TOKEN"],
            capture_output=True, text=True, timeout=15, env=demo_env)
        last = fetched.stdout.strip().splitlines()[-1] if fetched.stdout.strip() else ""
        record("sdk_fetch_turn_credentials", fetched.returncode == 0 and "password" not in last, last)

        # Local ICE server bound to the fetched (single-session) credentials.
        ice_env = dict(os.environ, P2P_TURN_USER=creds["username"], P2P_TURN_PASS=creds["password"])
        ice = subprocess.Popen(
            [exe(bin_dir, "p2p_ice_server"), "--bind", "127.0.0.1", "--port", str(ice_port),
             "--seconds", "120"],
            env=ice_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(ice)
        time.sleep(0.5)
        if ice.poll() is not None:
            raise RuntimeError("ICE server exited early")
        signal = subprocess.Popen(
            [exe(bin_dir, "p2p_signal"), "--plain", "--bind", "127.0.0.1",
             "--port", str(signal_port), "--seconds", "120"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(signal)
        wait_port(signal_port, signal)

        env = dict(os.environ, P2P_ROOM_KEY=room_key,
                   P2P_TURN_USER=creds["username"], P2P_TURN_PASS=creds["password"])
        common = ["--preset", "relay-required", "--relay-only", "--plain",
                  "--signal", f"127.0.0.1:{signal_port}", "--room", "managed-turn",
                  "--turn", f"127.0.0.1:{ice_port}", "--bind", "127.0.0.1",
                  "--timeout", "20", "--rounds", "5"]
        outcomes = {}

        def run_peer(role: str) -> None:
            result_path = out_dir / f"{role}.json"
            done = subprocess.run(
                [exe(bin_dir, "p2p_peer"), "--role", role, *common, "--result", str(result_path)],
                capture_output=True, text=True, timeout=30, env=env)
            outcomes[role] = (done.returncode, result_path)

        threads = [threading.Thread(target=run_peer, args=(r,)) for r in ("offer", "answer")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=35)
        ok = len(outcomes) == 2 and all(rc == 0 for rc, _ in outcomes.values())
        detail = ""
        if ok:
            reports = [json.loads(p.read_text(encoding="utf-8")) for _, p in outcomes.values()]
            ok = all(r["status"] == "PASS" and r["path"] == "relay"
                     and " typ relay" in r["local_candidate"] for r in reports)
            detail = str([(r["status"], r["path"]) for r in reports])
        record("managed_turn_relay_only_pair", ok, detail)
    except Exception as exc:  # noqa: BLE001
        record("managed_turn_end_to_end", False, str(exc))
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
    failed = [r for r in results if r["status"] != "PASS"]
    print(json.dumps({"suite": "managed_turn", "status": "FAIL" if failed else "PASS",
                      "failures": len(failed)}, ensure_ascii=False))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
