# LupoHack 1.2.0

![Original LupoHack fox mark](https://raw.githubusercontent.com/moipossas-afk/LupoHack/main/assets/logo/lupohack-fox-mark.png)

LupoHack is a local, defensive cybersecurity toolkit for authorized diagnostics, public-information lookups, and local file analysis. It provides a command-line interface and an interactive terminal menu. It has no remote backend, online account, or telemetry. The Social Authentication Lab briefly starts an isolated HTTP test server on IPv4 loopback only. Use LupoHack only on systems, networks, files, and data you are authorized to access.

Version 1.2.0 adds the isolated, synthetic Social Authentication Lab alongside the categorized interactive menu, original terminal branding, safe optional-tool inventory, and validated single-endpoint TLS inspection. See the [changelog](CHANGELOG.md) for details.

## Project status and scope

The V1 core includes environment diagnostics; DNS A, AAAA, MX, NS, TXT, and CNAME lookups; RDAP queries; TCP connectivity checks; one-endpoint TLS certificate inspection with default trust validation; limited HTTP(S) response-header inspection; local file hashes and metadata; local report history; JSON, CSV, and TXT export; and validated local JSON configuration. The interactive terminal has an original ASCII wordmark/fox banner and category-based submenus; optional external-tool inventory is a presence-only PATH lookup.

Optional external-tool adapters cover Sherlock username searches and detection/version checks plus confirmation-gated local launches for OWASP ZAP and Metasploit Framework. Their real binaries were not installed or tested in the validation environment. A successful PATH check is not an end-to-end integration test. ZAP API/scanning and automated Metasploit modules, exploits, payloads, or targets are not part of LupoHack V1. **LupoHack is not a vulnerability scanner.**

DNS queries disclose the queried domain to the configured resolver. RDAP and web requests contact their corresponding public services. Sherlock queries public websites and does not establish that a profile belongs to a particular person. Outputs are stored locally unless a user explicitly exports them.

TCP and TLS actions require explicit authorization. When `allowed_targets` is configured, it is enforced for both operations. Web inspection requires authorization and blocks non-public destinations and redirects to them. The configuration keys `require_scope_confirmation` and `allow_external_targets` are retained, but do not change these V1 runtime rules; do not rely on them to disable confirmation or grant scope.

## Compatibility and verification status

The package metadata declares Python 3.11 or later. Local validation ran on Python 3.12.3 in a Linux aarch64 Manus Sandbox. On 2026-10-22, the GitHub Actions test matrix passed on Ubuntu and Windows with Python 3.11 and 3.12. Kali Linux, macOS, and other Linux distributions were not verified. Passing CI does not establish complete native compatibility or end-to-end tests for optional external tools.

## Repository

The canonical repository is [`https://github.com/moipossas-afk/LupoHack`](https://github.com/moipossas-afk/LupoHack) (`https://github.com/moipossas-afk/LupoHack.git` for Git). Its public visibility and `main` default branch were confirmed through GitHub on 2026-10-22. The full `git clone https://github.com/moipossas-afk/LupoHack.git` command was tested without credentials. Clone it, then run `cd LupoHack`. The full Linux installation commands are below.

## Installation

Use the GitHub clone commands below, or open a supplied source archive/existing local LupoHack folder.

### Linux

#### Install from the owner-provided GitHub URL

This public repository URL was verified for unauthenticated Git read access on 2026-10-22. If access changes, use the source archive/local-folder method below or contact the repository owner.

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip

git clone https://github.com/moipossas-afk/LupoHack.git
cd LupoHack

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -e .

lupohack --help
lupohack diagnostics
lupohack
```

#### Install from a source archive or existing local folder

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
lupohack --help
lupohack diagnostics
lupohack
```

Some distributions require their `python3-venv` package before creating the virtual environment. The core installation installs LupoHack and its declared Python runtime dependency. It does not install system applications.

#### Update an existing Git checkout

From the LupoHack repository directory, fast-forward to the current release and reinstall the editable package inside its activated virtual environment:

```bash
git pull --ff-only origin main
python -m pip install -e .
lupohack --help
lupohack diagnostics
```

To pin an installation to this release rather than following `main`, use `git checkout v1.2.0` before reinstalling. PyPI distribution is not currently configured; use the GitHub source installation until a package index release is announced.

### Windows PowerShell

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
lupohack --help
lupohack diagnostics
lupohack
```

If PowerShell blocks script activation, do not change the machine-wide execution policy. Use the environment's executables directly:

```powershell
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\lupohack.exe --help
.\.venv\Scripts\lupohack.exe diagnostics
```

See the [general installation guide](docs/INSTALLATION.md), [Linux notes](docs/LINUX.md), [Kali Linux notes](docs/KALI_LINUX.md), and [Windows notes](docs/WINDOWS.md) for platform-specific details. These instructions are not a compatibility claim for platforms that were not tested.

## Android Lab and Termux

The **ANDROID LAB** menu and `lupohack android` command group provide authorized ADB device discovery and selection, USB/wireless connection management, diagnostics, local screenshots, optional visible scrcpy mirroring, app management, a confirmed device shell, and normal reboot. ADB and scrcpy are separate optional system applications; neither is installed by LupoHack. Device operations require explicit authorization and an online selected device.

Install ADB separately and check what the current environment supports:

```bash
lupohack android environment
lupohack android devices
lupohack android --help
```

Termux has a documented source-install path, but this project has not been run on a Termux device. ADB access, USB/OTG, wireless pairing, and graphical scrcpy support depend on the Android version and device configuration. Camera, microphone, and device-audio capture, device lock, and app enable/disable/suspend controls are not implemented. Read [Android Lab and Termux](docs/ANDROID_LAB.md) for exact setup commands, pairing instructions, capabilities, limits, security guidance, and troubleshooting before connecting a device.

## Social Authentication Lab

The **SOCIAL AUTHENTICATION LAB** submenu and `lupohack social-lab` commands teach authentication controls using an ephemeral local test server bound exclusively to `127.0.0.1` and fixed synthetic accounts. They demonstrate a bounded candidate-match visualization, password-policy checks, rate-limit detection, lockout enforcement, sanitized security events, and local reports. The module has no target/username/wordlist arguments, no proxy support, and no dependency beyond the Python standard library. It never contacts Instagram or another social service; outputs are marked **SIMULATED** and must not be described as live account test results. See [Social Authentication Lab](docs/SOCIAL_AUTHENTICATION_LAB.md) for the isolation model, procedures, event-log location, and limitations.

```bash
lupohack social-lab run
lupohack social-lab audit
lupohack social-lab events
```

### Development installation and removal

To install development dependencies, use `python -m pip install -e '.[dev]'` from an activated virtual environment. Run tests with `python -m pytest -q` and lint with `ruff check .`.

To remove the package from the active environment, run `python -m pip uninstall lupohack`. This does not uninstall optional system tools or delete local configuration, reports, or history. Remove the virtual environment and local data separately if that is what you intend.

## Optional external tools

Sherlock, OWASP ZAP, Metasploit Framework, and Git are not Python runtime dependencies. They are not installed by Core setup or in a batch. The Full Toolkit option displays individual plans; users choose and confirm each supported system change separately.

```bash
lupohack tools check
lupohack tools inventory
lupohack tools inventory --query git --status available
lupohack tools setup
lupohack tools setup --full
```

The Tool Manager displays plans for supported optional tools; requesting an installation can change system packages and require administrator privileges. See the [Tool Manager overview](docs/TOOLS.md) and the separate [Sherlock](docs/tools/sherlock.md), [OWASP ZAP](docs/tools/owasp-zap.md), and [Metasploit Framework](docs/tools/metasploit.md) guides before installing or launching an external tool.

## Common commands

```bash
lupohack diagnostics
lupohack osint dns example.org
lupohack osint rdap example.org
lupohack tools show sherlock
lupohack config show
lupohack config set allowed_targets '["lab.example"]'
lupohack network tcp lab.example 443 --authorized
lupohack network tls lab.example --authorized
lupohack web https://example.org --authorized
lupohack files hash ./sample.bin --algorithm sha256 -o hash.json
lupohack reports list
```

The `lab.example` commands above are examples, not authorization to connect. Replace them only with a host in your explicitly authorized scope. Read the [usage guide](docs/USAGE.md) and the [security policy](SECURITY.md) before using network or web functions.

## CLI and interactive menu

Run `lupohack GROUP --help` for each command group's exact syntax. The CLI groups are: `diagnostics`; `tools` (`inventory`, `check`, `show`, `install`, `launch`, `setup`); `android` (ADB environment/devices/connections, diagnostics, captures, scrcpy, shell, apps, and reboot); `social-lab` (`run`, `audit`, `events`); `osint` (`dns`, `rdap`, `username`); `network` (`dns`, `tcp`, `tls`); `web`; `files` (`hash`, `compare`); `reports` (`list`, `show`, `clear`, `export`); and `config` (`show`, `set`, `path`).

Run `lupohack` without arguments to open the ASCII fox/wordmark and categorized interactive menu: Reconnaissance, Network diagnostics, Web security, Files & forensics, Tools & environment, Reports & history, Settings & help, ANDROID LAB, and SOCIAL AUTHENTICATION LAB. Submenus use `B` to return, `0` for the main menu, `H` for contextual help, and `Q` to quit. Network operations require explicit confirmation; local launches, Android changes, and history deletion have separate confirmations. The terminal theme uses bold ANSI colors for headings, prompts, and status messages when attached to a compatible TTY, with an ASCII/NO_COLOR fallback. The terminal emulator controls font family and size; ANSI styling cannot reliably enlarge text. See the [terminal interface guide](docs/TERMINAL_INTERFACE.md).

`lupohack tools inventory` performs a fast presence-only lookup of the four optional catalog entries (Sherlock, OWASP ZAP, Metasploit Framework, and Git). It does not execute them or assert version, configuration, or readiness. Use `lupohack tools check` for the more detailed dependency and version probes.

`lupohack network tls HOST --authorized` makes one TLS handshake to the selected host and port (443 by default), with normal certificate-chain and hostname validation. It reports peer certificate metadata and expiry; it is not a port scan or a cryptographic audit. When `allowed_targets` is configured, TLS targets must match that allowlist.

## Configuration and local data

`lupohack config show` displays effective configuration, `lupohack config path` prints its path, and `lupohack config set FIELD JSON_VALUE` validates updates. The default configuration is under `~/.config/lupohack/config.json` on Unix-like systems or `%APPDATA%\lupohack\config.json` on Windows, subject to `XDG_CONFIG_HOME`. History and reports remain local unless explicitly exported. There is no automatic upload.

## Project structure

- `src/lupohack/cli.py`: CLI parser, direct commands, authorization checks, and result persistence.
- `src/lupohack/menu.py` and `console.py`: categorized interactive navigation, adaptive ASCII branding, and shared terminal styling.
- `src/lupohack/core/`: validation, result models, export, and local history.
- `src/lupohack/modules/`: DNS/RDAP, network/TLS, web, file services, and the loopback-only synthetic authentication simulator.
- `src/lupohack/integrations/`: external process runner, optional-tool adapters, and the centralized ADB service.
- `tests/`: offline tests using mocks and fixtures.
- `docs/`: installation, usage, module, security-boundary, and external-tool guides.

## License

LupoHack is licensed under the [MIT License](LICENSE).

## Development and contribution

Install the `dev` extra, then run `python -m pytest -q` and `ruff check .`. Tests are designed not to query public services or scan public targets. Review [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes. The [internationalization and readiness audit](docs/INTERNATIONALIZATION_AUDIT.md) records what was reviewed, what was corrected, and the remaining release gates.

## Troubleshooting

Start with `lupohack diagnostics` and `lupohack tools check`. If the `lupohack` command is not found, activate the correct virtual environment or invoke its `bin/lupohack` (Unix-like systems) or `Scripts/lupohack.exe` (Windows) executable directly. For DNS, report, or optional-tool issues, follow [INSTALLATION.md](docs/INSTALLATION.md) and [TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md). Do not run the application with administrator privileges just because an optional system-tool installer may require them.

## Publication readiness

No private security-reporting contact has been configured. Cross-platform CI and real external-tool integration testing also remain outstanding. See [SECURITY.md](SECURITY.md), [the roadmap](docs/ROADMAP.md), and the [validation report](docs/VALIDATION.md) for details.
