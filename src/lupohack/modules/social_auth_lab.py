"""Loopback-only authentication training simulator with synthetic accounts.

This module never connects to social media or accepts a remote target. Its short,
fixed demonstrations run against an ephemeral HTTP server bound only to 127.0.0.1.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Self
from uuid import uuid4

from lupohack.core.store import data_dir

_LOOPBACK = "127.0.0.1"
_SYNTHETIC_PASSWORDS = {
    "training-strong": "Tr@iningOnly-42",
    "training-weak": "lab123",
    "training-rate": "RateLab-Only!83",
    "training-lock": "LockLab-Only!61",
}
_ATTACK_CANDIDATES = ("password", "welcome123", "Tr@iningOnly-42")
_COMMON_TEST_PASSWORDS = {"password", "password123", "welcome", "12345678", "qwerty"}
_HASH_ITERATIONS = 50_000
_MAX_REQUEST_BYTES = 2_048


@dataclass(frozen=True)
class _Policy:
    rate_limit: int
    rate_window_seconds: float
    lockout_threshold: int
    lockout_seconds: float = 30.0


@dataclass
class _AccountState:
    salt: bytes
    digest: bytes
    failures: int = 0
    locked_until: float = 0.0


def _password_digest(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _HASH_ITERATIONS)


class _AuthState:
    """In-memory test accounts, policy counters and password-free event records."""

    def __init__(self, policy: _Policy):
        self.policy = policy
        self.lock = threading.Lock()
        self.accounts: dict[str, _AccountState] = {}
        self.recent_failures: dict[str, deque[float]] = {}
        self.events: list[dict[str, Any]] = []
        for username, password in _SYNTHETIC_PASSWORDS.items():
            salt = secrets.token_bytes(16)
            self.accounts[username] = _AccountState(salt, _password_digest(password, salt))

    def _event(self, username: str, outcome: str) -> dict[str, Any]:
        event = {
            "event_id": str(uuid4()),
            "timestamp": datetime.now(UTC).isoformat(),
            "event": "authentication_attempt",
            "account": username if username in self.accounts else "unrecognized-synthetic-label",
            "outcome": outcome,
            "source": _LOOPBACK,
            "simulated": True,
        }
        self.events.append(event)
        return event

    def authenticate(self, username: str, password: str) -> dict[str, Any]:
        """Verify a synthetic account and enforce its configured training controls."""
        now = time.monotonic()
        with self.lock:
            account = self.accounts.get(username)
            if account is None:
                event = self._event(username, "DENIED")
                return {"simulated": True, "status": "DENIED", "event_id": event["event_id"]}

            if account.locked_until > now:
                outcome = "LOCKED"
            else:
                if account.locked_until:
                    account.failures = 0
                    account.locked_until = 0.0
                failures = self.recent_failures.setdefault(username, deque())
                while failures and now - failures[0] > self.policy.rate_window_seconds:
                    failures.popleft()

                if len(failures) >= self.policy.rate_limit:
                    outcome = "RATE_LIMITED"
                elif hmac.compare_digest(_password_digest(password, account.salt), account.digest):
                    account.failures = 0
                    failures.clear()
                    outcome = "SUCCESS"
                else:
                    account.failures += 1
                    failures.append(now)
                    if account.failures >= self.policy.lockout_threshold:
                        account.locked_until = now + self.policy.lockout_seconds
                        outcome = "LOCKED"
                    else:
                        outcome = "FAILED"

            event = self._event(username, outcome)
            return {"simulated": True, "status": outcome, "event_id": event["event_id"]}


class _LoopbackHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False


class _LocalAuthTestServer:
    """Ephemeral loopback-only server; callers cannot supply host or port."""

    def __init__(self, policy: _Policy):
        self.state = _AuthState(policy)
        self.token = secrets.token_urlsafe(32)
        self.server: _LoopbackHTTPServer | None = None
        self.thread: threading.Thread | None = None

    def __enter__(self) -> Self:
        state = self.state
        token = self.token

        class Handler(BaseHTTPRequestHandler):
            server: _LoopbackHTTPServer

            def log_message(self, _format: str, *_args: object) -> None:
                return

            def _reply(self, status: int, payload: dict[str, Any]) -> None:
                encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(encoded)

            def do_POST(self) -> None:
                if self.client_address[0] != _LOOPBACK:
                    self._reply(403, {"simulated": True, "status": "LOOPBACK_ONLY"})
                    return
                if self.path != "/authenticate":
                    self._reply(404, {"simulated": True, "status": "NOT_FOUND"})
                    return
                supplied_token = self.headers.get("X-LupoHack-Lab", "")
                if not hmac.compare_digest(supplied_token, token):
                    self._reply(403, {"simulated": True, "status": "SESSION_REQUIRED"})
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    length = 0
                if not 1 <= length <= _MAX_REQUEST_BYTES:
                    self._reply(413, {"simulated": True, "status": "INVALID_SIZE"})
                    return
                try:
                    body = json.loads(self.rfile.read(length))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    self._reply(400, {"simulated": True, "status": "INVALID_REQUEST"})
                    return
                if not isinstance(body, dict):
                    self._reply(400, {"simulated": True, "status": "INVALID_REQUEST"})
                    return
                username, password = body.get("username"), body.get("password")
                if (
                    not isinstance(username, str)
                    or not isinstance(password, str)
                    or len(username) > 64
                    or len(password) > 128
                ):
                    self._reply(400, {"simulated": True, "status": "INVALID_REQUEST"})
                    return
                self._reply(200, state.authenticate(username, password))

        self.server = _LoopbackHTTPServer((_LOOPBACK, 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    @property
    def address(self) -> tuple[str, int]:
        if self.server is None:
            raise RuntimeError("The local simulator server is not running.")
        host, port = self.server.server_address[:2]
        return str(host), int(port)

    def attempt(self, username: str, password: str) -> dict[str, Any]:
        """Submit one test fixture only to the server owned by this context."""
        host, port = self.address
        if host != _LOOPBACK:
            raise RuntimeError("Safety check failed: the simulator must bind to IPv4 loopback.")
        connection = HTTPConnection(_LOOPBACK, port, timeout=3)
        try:
            body = json.dumps({"username": username, "password": password}).encode("utf-8")
            connection.request(
                "POST",
                "/authenticate",
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "Content-Length": str(len(body)),
                    "X-LupoHack-Lab": self.token,
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            payload = json.loads(response.read())
            if response.status != 200 or payload.get("simulated") is not True:
                raise RuntimeError("The local authentication simulator rejected the test request.")
            return payload
        finally:
            connection.close()

    def __exit__(self, _exc_type: object, _exc: object, _traceback: object) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        if self.thread is not None:
            self.thread.join(timeout=3)


def _append_events(events: list[dict[str, Any]]) -> Path:
    directory = data_dir() / "social-auth-lab"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = directory / "events.jsonl"
    with path.open("a", encoding="utf-8") as stream:
        for event in events:
            stream.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")
    if os.name == "posix":
        os.chmod(directory, 0o700)
        os.chmod(path, 0o600)
    return path


def _run_cases(
    username: str, candidates: tuple[str, ...], policy: _Policy
) -> tuple[list[str], list[dict[str, Any]]]:
    with _LocalAuthTestServer(policy) as simulator:
        host, _port = simulator.address
        if host != _LOOPBACK:
            raise RuntimeError("The simulator attempted to bind outside loopback.")
        outcomes = [simulator.attempt(username, candidate)["status"] for candidate in candidates]
        events = list(simulator.state.events)
    return outcomes, events


def run_local_simulation() -> dict[str, Any]:
    """Run bounded auth, rate-limit, and lockout demonstrations on synthetic accounts."""
    attack_outcomes, attack_events = _run_cases(
        "training-strong",
        _ATTACK_CANDIDATES,
        _Policy(rate_limit=5, rate_window_seconds=10.0, lockout_threshold=5),
    )
    rate_outcomes, rate_events = _run_cases(
        "training-rate",
        ("incorrect-demo-1", "incorrect-demo-2", "incorrect-demo-3"),
        _Policy(rate_limit=2, rate_window_seconds=10.0, lockout_threshold=8),
    )
    lock_candidates = (
        "incorrect-lock-1",
        "incorrect-lock-2",
        "incorrect-lock-3",
        "incorrect-lock-4",
    )
    lock_outcomes, lock_events = _run_cases(
        "training-lock",
        lock_candidates,
        _Policy(rate_limit=10, rate_window_seconds=10.0, lockout_threshold=3),
    )
    events = attack_events + rate_events + lock_events
    event_path = _append_events(events)

    attack_visualization = [
        {"attempt": number, "outcome": outcome, "simulated": True}
        for number, outcome in enumerate(attack_outcomes, start=1)
    ]
    return {
        "simulation_only": True,
        "target": "ephemeral local HTTP test server at 127.0.0.1",
        "external_network_used": False,
        "attack_visualization": attack_visualization,
        "synthetic_candidate_match": "SUCCESS" in attack_outcomes,
        "rate_limit_test": {
            "outcomes": rate_outcomes,
            "detected": "RATE_LIMITED" in rate_outcomes,
            "bypass_attempted": False,
        },
        "lockout_test": {
            "outcomes": lock_outcomes,
            "enforced": "LOCKED" in lock_outcomes,
        },
        "failure_monitoring": {
            "events_recorded": len(events),
            "failed_or_blocked": sum(
                event["outcome"] in {"FAILED", "LOCKED", "RATE_LIMITED"} for event in events
            ),
            "plaintext_passwords_logged": False,
        },
        "event_log": str(event_path),
        "report_kind": "SIMULATED — not an Instagram or other live-service test",
    }


def audit_synthetic_password_policy() -> dict[str, Any]:
    """Audit fixed synthetic fixtures without returning or persisting their values."""
    results = []
    for username, password in _SYNTHETIC_PASSWORDS.items():
        checks = {
            "minimum_length_12": len(password) >= 12,
            "uppercase": any(char.isupper() for char in password),
            "lowercase": any(char.islower() for char in password),
            "digit": any(char.isdigit() for char in password),
            "symbol": any(not char.isalnum() for char in password),
            "not_common_test_value": password.lower() not in _COMMON_TEST_PASSWORDS,
        }
        passed = [name for name, ok in checks.items() if ok]
        failed = [name for name, ok in checks.items() if not ok]
        results.append(
            {
                "synthetic_account": username,
                "status": "PASS" if not failed else "REVIEW",
                "checks_passed": passed,
                "checks_failed": failed,
                "score": f"{len(passed)}/{len(checks)}",
                "password_value_returned": False,
            }
        )
    return {
        "simulation_only": True,
        "target": "fixed in-memory synthetic accounts",
        "policy": [
            "minimum 12 characters",
            "uppercase and lowercase letters",
            "at least one digit and one symbol",
            "screen against a tiny built-in training-only common-value set",
        ],
        "accounts": results,
        "live_breach_corpus_used": False,
        "report_kind": "SIMULATED — not an Instagram or other live-service test",
    }


def read_security_events(limit: int = 100) -> dict[str, Any]:
    """Return recent sanitized simulator events; never read system or external logs."""
    if not 1 <= limit <= 500:
        raise ValueError("Event limit must be between 1 and 500.")
    path = data_dir() / "social-auth-lab" / "events.jsonl"
    events: list[dict[str, Any]] = []
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines()[-limit:]:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict) and event.get("simulated") is True:
                events.append(event)
    return {
        "simulation_only": True,
        "event_count": len(events),
        "events": events,
        "path": str(path),
        "plaintext_passwords_logged": False,
    }
