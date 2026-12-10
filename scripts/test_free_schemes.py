#!/usr/bin/env python3
"""Free-scheme matrix for the SDK presets (docs/public-sdk-design.md §11).

Offline-deterministic cases always run:
  * preset config rejects (unknown preset, managed-TURN credentials missing,
    planned features fail closed);
  * loopback broker + local STUN/TURN (p2p_ice_server) direct pair using the
    free-direct-norelay preset with an explicit loopback --stun override.

External public STUN probes (Cloudflare/Google) only run with --external and
are informational: offline CI must not flake on third-party availability.
"""
import argparse
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEY = secrets.token_hex(32)
results = []


def exe(bin_dir: Path, name: str) -> str:
    candidate = bin_dir / (name + (".exe" if os.name == "nt" else ""))
    return str(candidate if candidate.exists() else bin_dir / name)


def record(name: str, ok: bool, detail: str = "") -> None:
    results.append({"case": name, "status": "PASS" if ok else "FAIL", "detail": detail})
    print(json.dumps(results[-1], ensure_ascii=False), flush=True)


def free_tcp_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_listening(port: int, proc: subprocess.Popen, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early with {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} never listened")


def run_preset_rejects(bin_dir: Path) -> None:
    peer = exe(bin_dir, "p2p_peer")
    env = dict(os.environ, P2P_ROOM_KEY=KEY, P2P_TURN_USER="u", P2P_TURN_PASS="p")
    cases = [
        ("preset_unknown_rejected", ["--preset", "bogus"], "Unknown --preset value"),
        ("managed_turn_needs_credentials", ["--preset", "free-direct"],
         "managed TURN requires a credential provider"),
        ("public_beta_peer_rejects_session_only",
         ["--preset", "public-beta", "--turn", "127.0.0.1:3478"],
         "public-beta requires the SDK Session API"),
        ("lan_only_peer_rejects_session_only", ["--preset", "lan-only"],
         "lan-only requires the SDK Session API"),
        ("manual_preset_needs_manual_flag", ["--preset", "manual-noserver"],
         "requires --manual"),
    ]
    for name, extra, needle in cases:
        try:
            done = subprocess.run(
                [peer, "--role", "offer", "--room", "demo", *extra],
                capture_output=True, text=True, timeout=15, env=env)
            ok = done.returncode == 1 and needle in done.stdout
            record(name, ok, "" if ok else f"exit={done.returncode} out={done.stdout[-200:]}")
        except Exception as exc:  # noqa: BLE001 - report as a failed case
            record(name, False, str(exc))


def run_loopback_pair(bin_dir: Path, out_dir: Path) -> None:
    name = "loopback_broker_direct_free_direct_norelay"
    signal_port, ice_port = free_tcp_port(), free_udp_port()
    signal = ice = None
    try:
        signal = subprocess.Popen(
            [exe(bin_dir, "p2p_signal"), "--plain", "--bind", "127.0.0.1",
             "--port", str(signal_port), "--seconds", "60"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_listening(signal_port, signal)
        ice = subprocess.Popen(
            [exe(bin_dir, "p2p_ice_server"), "--bind", "127.0.0.1",
             "--port", str(ice_port), "--seconds", "60"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)
        if ice.poll() is not None:
            raise RuntimeError("local ICE server exited early")
        env = dict(os.environ, P2P_ROOM_KEY=KEY)
        common = ["--preset", "free-direct-norelay", "--mode", "lite",
                  "--stun", f"127.0.0.1:{ice_port}", "--bind", "127.0.0.1",
                  "--plain", "--signal", f"127.0.0.1:{signal_port}",
                  "--room", "free-schemes", "--rounds", "5", "--timeout", "20"]
        outcomes = {}

        def run_peer(role: str) -> None:
            result_path = out_dir / f"{role}.json"
            done = subprocess.run(
                [exe(bin_dir, "p2p_peer"), "--role", role, *common,
                 "--result", str(result_path)],
                capture_output=True, text=True, timeout=30, env=env)
            outcomes[role] = (done.returncode, result_path)

        threads = [threading.Thread(target=run_peer, args=(role,))
                   for role in ("offer", "answer")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=35)
        if any(rc != 0 for rc, _ in outcomes.values()) or len(outcomes) != 2:
            raise RuntimeError(f"peer exits: { {k: v[0] for k, v in outcomes.items()} }")
        reports = [json.loads(path.read_text(encoding="utf-8"))
                   for _, path in outcomes.values()]
        ok = all(r["status"] == "PASS" and r["path"] == "direct" and r["echo_verified"] == 5
                 and r.get("completion_handshake") for r in reports)
        record(name, ok, "" if ok else str(reports))
    except Exception as exc:  # noqa: BLE001
        record(name, False, str(exc))
    finally:
        for proc in (ice, signal):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


def run_demo_pair(bin_dir: Path) -> None:
    """Two p2p_sdk_demo processes through the Session engine (broker + LAN cases)."""
    env = dict(os.environ, P2P_ROOM_KEY=KEY)
    cases = [
        ("sdk_demo_broker_pair",
         ["--preset", "free-direct-norelay"]),
        ("sdk_demo_lan_pair",
         ["--preset", "lan-only", "--lan-target", "127.0.0.1"]),
    ]
    signal_port = free_tcp_port()
    signal = None
    try:
        outcomes = {}

        def run_one(label: str, role: str, extra: list[str]) -> None:
            done = subprocess.run(
                [exe(bin_dir, "p2p_sdk_demo"), "--role", role, "--room", "demo-" + label,
                 "--timeout", "25", *extra],
                capture_output=True, text=True, timeout=35, env=env)
            outcomes[role] = (done.returncode, done.stdout)

        for label, preset_args in cases:
            extra = list(preset_args)
            if "lan-only" not in label:
                signal = subprocess.Popen(
                    [exe(bin_dir, "p2p_signal"), "--plain", "--bind", "127.0.0.1",
                     "--port", str(signal_port), "--seconds", "60"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                wait_listening(signal_port, signal)
                extra += ["--signal", f"127.0.0.1:{signal_port}", "--plain",
                          "--stun", "127.0.0.1:9"]
            outcomes = {}
            threads = [
                threading.Thread(target=run_one, args=(label, "offer",
                                                       [*extra, "--expect", "echo:hello-sdk"])),
                threading.Thread(target=run_one, args=(label, "answer",
                                                       [*extra, "--echo", "--exit-after-echo"])),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=40)
            ok = (len(outcomes) == 2 and all(rc == 0 for rc, _ in outcomes.values())
                  and all('"status":"PASS"' in out and '"path":"direct"' in out
                          for _, out in outcomes.values()))
            record(label, ok, "" if ok else str(outcomes)[:300])
            if signal is not None:
                signal.terminate()
                try:
                    signal.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    signal.kill()
                signal = None
    except Exception as exc:  # noqa: BLE001
        record("sdk_demo_pair", False, str(exc))
        if signal is not None and signal.poll() is None:
            signal.terminate()


def run_external(bin_dir: Path, out_dir: Path) -> None:
    peer = exe(bin_dir, "p2p_peer")
    for label, server in (("cloudflare", "stun.cloudflare.com:3478"),
                          ("google", "stun.l.google.com:19302"),
                          ("nextcloud", "stun.nextcloud.com:3478")):
        result_path = out_dir / f"stun-{label}.json"
        try:
            done = subprocess.run(
                [peer, "--stun-test", "--stun", server, "--timeout", "5",
                 "--result", str(result_path)],
                capture_output=True, text=True, timeout=20)
            status = "FAIL"
            if result_path.exists():
                status = json.loads(result_path.read_text(encoding="utf-8")).get("status", "FAIL")
            # Informational only: never fail the suite on third-party reachability.
            record(f"external_stun_{label}", True, f"exit={done.returncode} status={status}")
        except Exception as exc:  # noqa: BLE001
            record(f"external_stun_{label}", True, f"informational: {exc}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", default=str(ROOT / "build" / "bin"))
    parser.add_argument("--out", default=str(ROOT / "reports" / "free-schemes"))
    parser.add_argument("--external", action="store_true",
                        help="also probe public Cloudflare/Google STUN (informational)")
    args = parser.parse_args()
    bin_dir, out_dir = Path(args.bin), Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    run_preset_rejects(bin_dir)
    run_loopback_pair(bin_dir, out_dir)
    run_demo_pair(bin_dir)
    if args.external:
        run_external(bin_dir, out_dir)
    failed = [r for r in results if r["status"] != "PASS"]
    print(json.dumps({"suite": "free_schemes", "status": "FAIL" if failed else "PASS",
                      "failures": len(failed)}, ensure_ascii=False))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
