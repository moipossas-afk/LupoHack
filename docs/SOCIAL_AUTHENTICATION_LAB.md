# SOCIAL AUTHENTICATION LAB

## Purpose and safety boundary

The Social Authentication Lab is a local training module for observing authentication safeguards with synthetic accounts. It runs an ephemeral HTTP test server bound exclusively to `127.0.0.1`, uses a random local port and per-session token, and shuts the server down when each scenario ends. No request is sent to Instagram or any other social-media service. All output is simulation output and must not be represented as a real Instagram test result.

The module intentionally does not accept a host, URL, account name, password list, or user-supplied candidate list. It has no proxy or Tor integration, no credential attack against a live service, no rate-limit bypass, and no unauthorized account-access capability. Do not extend it to target a real social platform.

## InstaInsane technical-reference review

The public InstaInsane repository was reviewed statically as an educational/technical reference on 2026-12-16. Its public README and shell entrypoint describe a Bash command-line workflow for password-guessing attempts against Instagram, including Tor use, parallel attempts, and claims about bypassing platform limits. Its installer is a Bash/`apt-get` script that requires root; the documented toolchain includes Tor, `curl`, `openssl`, and standard Unix utilities. The materials also describe interactive prompts, ANSI terminal output, progress, and save/resume behavior.

That reference was not executed, installed, or copied. Its attack mechanisms, code, assets, and operational workflow are not part of LupoHack. LupoHack adopts only the general educational concept of a dedicated terminal workflow and clearly labelled progress/results, while implementing a different local-only simulator with fixed synthetic fixtures.

Sources reviewed:

- [InstaInsane repository](https://github.com/aladdin-pvt/instainsane)
- [README](https://github.com/aladdin-pvt/instainsane/blob/main/README.md)
- [Shell entrypoint](https://raw.githubusercontent.com/aladdin-pvt/instainsane/main/instainsane.sh)
- [Installer](https://raw.githubusercontent.com/aladdin-pvt/instainsane/main/install.sh)

These are mutable upstream URLs; this summary records the reviewed public materials, not a guarantee that upstream remains unchanged.

## Installation and dependencies

Install LupoHack using the existing project instructions in [INSTALLATION.md](INSTALLATION.md). No new Python package or system utility is required for this module: it uses the Python standard library. Existing project installation requirements, including Python 3.11+ and the project's existing `dnspython` runtime dependency, remain unchanged. The simulator does not install or invoke Tor, `curl`, OpenSSL command-line tools, or an external authentication service.

## Use

CLI:

```bash
lupohack social-lab run
lupohack social-lab audit
lupohack social-lab events
```

The interactive terminal menu provides category 9, **SOCIAL AUTHENTICATION LAB**. Its options show the bounded authentication simulation, run the synthetic password-policy audit, review sanitized events, or return to the main menu.

### Simulated authentication scenarios

`run` starts short-lived local simulators and runs three predefined demonstrations:

- A fixed three-candidate demonstration against `training-strong` to visualize failures and a synthetic match.
- A rate-limit scenario against `training-rate`, configured to reject further attempts after two failures within the test window.
- A lockout scenario against `training-lock`, configured to lock after three failed attempts.

The names and passwords are hard-coded training fixtures, not real account data. They are not printed in results or event records. The implementation uses salted PBKDF2-HMAC-SHA256 digests in memory for authentication checks. The weak synthetic fixture exists only to make policy-audit findings demonstrable.

### Password-policy audit

`audit` checks the fixed synthetic fixtures for minimum length, character classes, and membership in a tiny built-in training-only list of common values. It does not accept or collect user passwords, query a breach corpus, or claim to measure real-world password strength. Results identify synthetic fixture labels and failed policy checks, never the password values.

### Event log and reports

The simulation appends JSON Lines events to `social-auth-lab/events.jsonl` under LupoHack's local data directory (normally `~/.local/share/lupohack/`). The event fields include a random event ID, timestamp, synthetic account label, outcome, loopback source, and `simulated: true`; request passwords are not recorded. On POSIX systems, the directory is set to mode `0700` and the file to `0600`. Local reports are also stored by the existing LupoHack report/history system. Use `lupohack social-lab events` to review the most recent sanitized simulator events. Local data can be removed through existing report/history controls or by deleting the Social Lab data directory when LupoHack is closed.

All command output includes `simulation_only: true`, and each event includes `simulated: true`. Run and audit reports also include a `report_kind` statement that they are not Instagram or other live-service tests.

## Isolation and implementation limits

- The server binds to IPv4 loopback only and selects an ephemeral port; callers cannot supply either value.
- The client uses `HTTPConnection` to the fixed loopback address and a per-session random token.
- The server accepts a single authentication route, rejects non-loopback peers, validates request size and field types, and suppresses default request logging.
- Attempts, rate limits, and lockout state exist only in the in-memory simulator for each scenario.
- The fixed fixtures and candidate list are deliberately small and immutable from the CLI.
- This simulator is not a production authentication service, load tester, password-strength meter, or proof of how Instagram or any other provider behaves.

## Testing

From the repository root, run:

```bash
python -m pytest -q tests/test_social_auth_lab.py
python -m pytest -q
ruff format --check .
ruff check .
```

The Social Lab tests check the bounded outcomes, rate-limit detection, lockout, password-policy results, event redaction, menu integration, and CLI rejection of a target argument. They are local automated tests, not tests against Instagram. The test suite redirects the event directory to a temporary location; normal CLI use writes only to LupoHack's local data directory.

When manually reviewing output, check that the report says `SIMULATED`, that `external_network_used` is false, and that neither results nor the event log contain any fixture password. Never replace these assertions with claims of live Instagram testing.
