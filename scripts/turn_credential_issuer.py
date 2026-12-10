#!/usr/bin/env python3
"""Short-lived TURN credential issuer (coturn `use-auth-secret` compatible).

The SDK never embeds long-term TURN secrets. Host apps (or this reference
issuer) mint per-session credentials:

    username = "<expiry_unix>:<user>"
    password = base64(HMAC-SHA1(shared_secret, username))

coturn validates these dynamically when configured with the same shared
secret (`use-auth-secret` + `static-auth-secret`), so no credential list has
to be pushed to the TURN fleet. Requests require `Authorization: Bearer
<issuer-token>`; both secrets come from the environment and are never logged.

Run:  NP2P_ISSUER_TOKEN=... NP2P_TURN_AUTH_SECRET=... \
      python scripts/turn_credential_issuer.py --bind 0.0.0.0 --port 8911
Self-check (deterministic, no server):  --self-test
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

MAX_TTL = 86400
RATE_LIMIT = 60  # requests per IP per minute


def mint_credentials(secret: str, user: str, host: str, port: int, now: int, ttl: int) -> dict:
    ttl = max(60, min(ttl, MAX_TTL))
    expires = now + ttl
    username = f"{expires}:{user}"
    password = base64.b64encode(
        hmac.new(secret.encode(), username.encode(), hashlib.sha1).digest()
    ).decode()
    return {
        "username": username,
        "password": password,
        "host": host,
        "port": port,
        "expires_at": expires,
    }


def mint_cloudflare_credentials(now: int, ttl: int) -> dict:
    """Exchange the operator's Cloudflare API token for short-lived TURN creds.

    Requires NP2P_CLOUDFLARE_API_TOKEN / _ACCOUNT_ID / _TURN_KEY_ID. The API
    token stays server-side; clients only ever see the minted pair.
    """
    _, account, key_id = (
        os.environ.get("NP2P_CLOUDFLARE_API_TOKEN", ""),
        os.environ.get("NP2P_CLOUDFLARE_ACCOUNT_ID", ""),
        os.environ.get("NP2P_CLOUDFLARE_TURN_KEY_ID", ""),
    )
    if not account or not key_id:
        raise RuntimeError("cloudflare issuer not configured")
    ttl = max(60, min(ttl, MAX_TTL))
    url = (f"https://api.cloudflare.com/client/v4/accounts/{account}"
           f"/realtime/turn/keys/{key_id}/credentials")
    request = urllib.request.Request(
        url, data=b"{}", method="POST",
        headers={"Authorization": f"Bearer {os.environ['NP2P_CLOUDFLARE_API_TOKEN']}",
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        payload = json.loads(response.read().decode())
    result = payload.get("result") or {}
    if not result.get("username") or not result.get("password"):
        raise RuntimeError("cloudflare credential response malformed")
    return {
        "username": result["username"],
        "password": result["password"],
        "host": "turn.cloudflare.com",
        "port": 3478,
        "expires_at": now + ttl,
    }


class IssuerState:
    def __init__(self) -> None:
        self.token = os.environ.get("NP2P_ISSUER_TOKEN", "")
        self.secret = os.environ.get("NP2P_TURN_AUTH_SECRET", "")
        self.provider = os.environ.get("NP2P_TURN_PROVIDER", "coturn")
        self.host = os.environ.get("NP2P_TURN_HOST", "127.0.0.1")
        self.port = int(os.environ.get("NP2P_TURN_PORT", "3478"))
        self.user = os.environ.get("NP2P_TURN_USER_PREFIX", "np2p")
        self.attempts: dict[str, list[float]] = {}


STATE = IssuerState()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:  # keep secrets out of logs
        pass

    def _json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 (http.server naming)
        parsed = urlparse(self.path)
        if parsed.path not in ("/credentials", "/"):
            self._json(404, {"error": "not_found"})
            return
        auth = self.headers.get("Authorization", "")
        if not STATE.token or not hmac.compare_digest(auth, f"Bearer {STATE.token}"):
            self._json(401, {"error": "unauthorized"})
            return
        now = time.time()
        attempts = [t for t in STATE.attempts.get(self.client_address[0], []) if t > now - 60]
        attempts.append(now)
        STATE.attempts[self.client_address[0]] = attempts
        if len(attempts) > RATE_LIMIT:
            self._json(429, {"error": "rate_limited"})
            return
        query = parse_qs(parsed.query)
        try:
            ttl = int(query.get("ttl", ["3600"])[0])
        except ValueError:
            ttl = 3600
        try:
            if STATE.provider == "cloudflare":
                self._json(200, mint_cloudflare_credentials(int(now), ttl))
            elif STATE.secret:
                self._json(200, mint_credentials(STATE.secret, STATE.user, STATE.host, STATE.port,
                                                 int(now), ttl))
            else:
                self._json(503, {"error": "issuer_not_configured"})
        except Exception:
            self._json(502, {"error": "issuer_upstream_failed"})


def self_test() -> int:
    got = mint_credentials("test-secret", "np2p", "turn.example.test", 3478, 1_700_000_000, 3600)
    expected_password = base64.b64encode(
        hmac.new(b"test-secret", b"1700003600:np2p", hashlib.sha1).digest()
    ).decode()
    ok = (
        got["username"] == "1700003600:np2p"
        and got["password"] == expected_password
        and got["expires_at"] == 1_700_003_600
    )
    print(json.dumps({"self_test": "PASS" if ok else "FAIL", **got}))
    return 0 if ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8911)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if not STATE.token:
        print("NP2P_ISSUER_TOKEN must be set", flush=True)
        return 2
    if STATE.provider != "cloudflare" and not STATE.secret:
        print("NP2P_TURN_AUTH_SECRET must be set (or NP2P_TURN_PROVIDER=cloudflare)", flush=True)
        return 2
    server = ThreadingHTTPServer((args.bind, args.port), Handler)
    print(f"turn credential issuer listening on {args.bind}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
