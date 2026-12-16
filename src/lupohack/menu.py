"""Categorized interactive console menu over the existing LupoHack services."""

from __future__ import annotations

import json
import shutil
import textwrap
from getpass import getpass
from pathlib import Path

from lupohack.config import config_path, load_config, set_config_value
from lupohack.console import paint, prompt_text, render_banner, section_title, status_text
from lupohack.core.export import export_result
from lupohack.core.store import clear_history, data_dir, history
from lupohack.diagnostics import diagnostics
from lupohack.integrations import android as android_lab
from lupohack.integrations.lab_tools import launch_tool
from lupohack.integrations.sherlock import search_username
from lupohack.integrations.tool_manager import (
    CATALOG,
    check_all,
    inspect_tool,
    install_selected,
    installation_plan,
    tool_inventory,
)
from lupohack.modules.files import compare_files, file_info
from lupohack.modules.network import dns_lookup, tcp_check
from lupohack.modules.osint import dns_records, rdap_lookup
from lupohack.modules.social_auth_lab import (
    audit_synthetic_password_policy,
    read_security_events,
    run_local_simulation,
)
from lupohack.modules.tls import inspect_tls
from lupohack.modules.web import inspect_url

CATEGORIES = {
    "1": (
        "Reconnaissance",
        "Public DNS records, RDAP registration data, and Sherlock username search.",
        (("1", "DNS records"), ("2", "RDAP lookup"), ("3", "Sherlock username search")),
    ),
    "2": (
        "Network diagnostics",
        "DNS resolution, one authorized TCP connection, or one verified TLS handshake.",
        (
            ("1", "DNS resolution"),
            ("2", "TCP connectivity check"),
            ("3", "TLS certificate inspection"),
        ),
    ),
    "3": (
        "Web security",
        "Non-invasive HTTP(S) response-header and redirect inspection.",
        (("1", "Inspect an HTTP(S) URL"),),
    ),
    "4": (
        "Files & forensics",
        "Local file metadata, cryptographic hashes, and file comparison.",
        (("1", "Hash and inspect file metadata"), ("2", "Compare two files")),
    ),
    "5": (
        "Tools & environment",
        "Presence-only inventory, explicit dependency checks, and optional tool management.",
        (
            ("1", "Browse tool inventory"),
            ("2", "Run detailed dependency checks"),
            ("3", "Inspect one optional tool"),
            ("4", "Show installation guide / install Sherlock"),
            ("5", "Launch local OWASP ZAP or Metasploit"),
            ("6", "Show setup plans"),
            ("7", "Authorized lab safety guide"),
        ),
    ),
    "6": (
        "Reports & history",
        "View locally stored operations, export a result, or clear local history.",
        (
            ("1", "List history"),
            ("2", "View a result by ID"),
            ("3", "Export a result"),
            ("4", "Clear history"),
        ),
    ),
    "7": (
        "Settings & help",
        "Inspect diagnostics or view and update validated local configuration.",
        (
            ("1", "Environment diagnostics"),
            ("2", "View configuration"),
            ("3", "Update a configuration field"),
            ("4", "Authorization and help"),
        ),
    ),
    "8": (
        "ANDROID LAB",
        "Authorized ADB device connection, diagnostics, screenshots, scrcpy, apps and power controls.",
        (
            ("1", "Connections, ADB server and device selection"),
            ("2", "Wireless debugging and TCP/IP"),
            ("3", "Device information and camera/audio capability check"),
            ("4", "Capture a local screenshot"),
            ("5", "Visible scrcpy mirror and control"),
            ("6", "Interactive ADB shell"),
            ("7", "Application management and state"),
            ("8", "Normal device reboot"),
        ),
    ),
    "9": (
        "SOCIAL AUTHENTICATION LAB",
        "Loopback-only simulator, synthetic accounts, password policy, rate limits, lockout and events.",
        (
            ("1", "Run bounded local authentication simulation"),
            ("2", "Audit synthetic password policies"),
            ("3", "Review local simulation security events"),
            ("4", "Show isolation and safety boundaries"),
        ),
    ),
}


_MENU_HELP = (
    "Only the displayed operations exist in this release; external tools remain optional. "
    "B returns to the previous menu, 0 returns to the main menu, H shows contextual help, "
    "Q exits, and R refreshes a list where supported. Network connections require an explicit "
    "authorization confirmation. Configure allowed_targets to restrict network operations."
)

_SOCIAL_LAB_HELP = (
    "SOCIAL AUTHENTICATION LAB runs only against an ephemeral HTTP server bound to 127.0.0.1. "
    "It uses four fixed synthetic accounts and tiny built-in candidate sets. It has no target, "
    "username, wordlist, proxy, or live-service option. No Instagram or other social-media "
    "service is contacted; results are simulations, not real account tests."
)


def _prompt(label: str) -> str:
    try:
        return input(prompt_text(label)).strip()
    except (EOFError, KeyboardInterrupt):
        return "Q"


def _android_confirmation(message: str, phrase: str) -> bool:
    return _prompt(f"{message} Type {phrase}: ") == phrase


def _android_authorized() -> bool:
    return _prompt("Confirm you own or are authorized to manage this device. Type YES: ") == "YES"


def _android_menu(action: str, save, emit) -> None:
    if action == "1":
        emit(android_lab.inspect_android_environment())
        emit(android_lab.list_devices())
        choice = _prompt(
            "[S]elect active device, [A]DB server start, [T]op/stop server, [R]estart, Enter back: "
        ).upper()
        if choice == "S":
            serial = _prompt("Exact ADB serial: ")
            data = android_lab.select_device(serial)
            save("android_lab", "select_device", serial, data)
        elif choice == "A":
            data = android_lab.server_action("start")
            save("android_lab", "server_start", "local ADB server", data)
        elif choice in {"T", "R"}:
            operation = "stop" if choice == "T" else "restart"
            phrase = f"{operation.upper()} ADB SERVER"
            if _android_confirmation("This affects every local application using ADB.", phrase):
                data = android_lab.server_action(operation)
                save("android_lab", f"server_{operation}", "local ADB server", data)
            else:
                emit({"status": "CANCELLED", "action": operation})
    elif action == "2":
        if not _android_authorized():
            emit({"status": "CANCELLED"})
            return
        choice = _prompt(
            "[P]air, [C]onnect, [D]isconnect endpoint, [A]ll TCP disconnect, [T]CP/IP mode, [U]SB mode: "
        ).upper()
        if choice in {"P", "C"}:
            host = _prompt("Device-displayed IP/host (no port): ")
            port_text = _prompt("Device-displayed pairing/connection port: ")
            port = int(port_text)
            endpoint = f"{host}:{port}"
            verb = "PAIR" if choice == "P" else "CONNECT"
            if not _android_confirmation(
                "Confirm this known device endpoint.", f"{verb} {endpoint}"
            ):
                emit({"status": "CANCELLED", "endpoint": endpoint})
                return
            if choice == "P":
                try:
                    code = getpass("Pairing code shown on the device (input hidden): ")
                except (EOFError, KeyboardInterrupt):
                    emit({"status": "CANCELLED", "endpoint": endpoint})
                    return
                data = android_lab.pair_device(host, port, code)
            else:
                data = android_lab.connect_device(host, port)
            save("android_lab", verb.lower(), endpoint, data)
        elif choice == "D":
            host = _prompt("Known ADB TCP/IP host: ")
            port = int(_prompt("ADB TCP/IP port: "))
            if _android_confirmation(
                "Disconnect this TCP/IP transport.", f"DISCONNECT {host}:{port}"
            ):
                data = android_lab.disconnect_device(host, port)
                save("android_lab", "disconnect", f"{host}:{port}", data)
        elif choice == "A":
            if _android_confirmation(
                "USB devices remain connected; this disconnects all ADB TCP/IP transports.",
                "DISCONNECT ALL ADB TCPIP",
            ):
                data = android_lab.disconnect_device()
                save("android_lab", "disconnect", "all TCP/IP transports", data)
        elif choice in {"T", "U"}:
            serial = android_lab.resolve_device()
            if choice == "T":
                port = int(_prompt("TCP/IP listening port: "))
                phrase = f"ENABLE ADB TCPIP {serial} {port}"
                message = "This may expose ADB on a network port."
                operation = "tcpip"
            else:
                phrase = f"ADB USB {serial}"
                message = "Request return to USB ADB mode."
                operation = "usb_mode"
            if _android_confirmation(message, phrase):
                data = (
                    android_lab.tcpip_mode(serial, port)
                    if choice == "T"
                    else android_lab.usb_mode(serial)
                )
                save("android_lab", operation, serial, data)
            else:
                emit({"status": "CANCELLED", "serial": serial})
    elif action == "3":
        if not _android_authorized():
            emit({"status": "CANCELLED"})
            return
        data = android_lab.device_info()
        save("android_lab", "device_info", data["serial"], data)
    elif action == "4":
        capture_action = _prompt(
            "[C]apture current screen, [L]ist saved captures, Enter back: "
        ).upper()
        if capture_action == "L":
            serial_filter = _prompt("Exact serial filter (Enter for all devices): ") or None
            data = android_lab.list_captures(serial_filter)
            save("android_lab", "list_captures", serial_filter or "all devices", data)
            return
        if capture_action != "C":
            emit({"status": "CANCELLED"})
            return
        if not _android_authorized():
            emit({"status": "CANCELLED"})
            return
        serial = android_lab.resolve_device()
        if _android_confirmation(
            "Capture the visible screen to local storage only.", f"CAPTURE SCREEN {serial}"
        ):
            data = android_lab.capture_screenshot(serial)
            save("android_lab", "screenshot", serial, data)
        else:
            emit({"status": "CANCELLED", "serial": serial})
    elif action == "5":
        if not _android_authorized():
            emit({"status": "CANCELLED"})
            return
        serial = android_lab.resolve_device()
        if _android_confirmation(
            "Open a visible scrcpy window; audio forwarding is off.", f"START MIRROR {serial}"
        ):
            data = android_lab.mirror_device(serial)
            save("android_lab", "mirror", serial, data)
        else:
            emit({"status": "CANCELLED", "serial": serial})
    elif action == "6":
        if not _android_authorized():
            emit({"status": "CANCELLED"})
            return
        serial = android_lab.resolve_device()
        from lupohack.cli import _android_shell_session

        if _android_confirmation(
            "ADB shell commands run on the device and may modify or delete data.",
            f"OPEN SHELL {serial}",
        ):
            _android_shell_session(serial)
        else:
            emit({"status": "CANCELLED", "serial": serial})
    elif action == "7":
        if not _android_authorized():
            emit({"status": "CANCELLED"})
            return
        serial = android_lab.resolve_device()
        app_action = _prompt(
            "[L]ist, [I]nstall, [U]ninstall, [E]xtract APK, [O]pen, [S]top, "
            "[R]estart, app [D]etails, app s[T]ate: "
        ).upper()
        if app_action == "L":
            data = android_lab.list_apps(serial)
            save("android_lab", "app_list", serial, data)
        elif app_action == "I":
            path = _prompt("Local APK path: ")
            name = Path(path).name
            if _android_confirmation(
                f"Install local APK {path!r} on {serial}.", f"INSTALL {serial} {name}"
            ):
                data = android_lab.install_apk(serial, path, confirmed=True)
                save("android_lab", "app_install", serial, data)
        elif app_action in {"D", "T"}:
            package = _prompt("Exact Android package name: ")
            data = (
                android_lab.app_info(serial, package)
                if app_action == "D"
                else android_lab.app_state(serial, package)
            )
            save(
                "android_lab",
                "app_info" if app_action == "D" else "app_state",
                f"{serial}:{package}",
                data,
            )
        else:
            package = _prompt("Exact Android package name: ")
            if app_action == "U":
                operation, phrase = "app_uninstall", f"UNINSTALL {serial} {package}"
                message = "Uninstall this package; app data may be affected."
            elif app_action == "E":
                operation, phrase = "app_extract", f"EXTRACT APK {serial} {package}"
                message = "Copy this package's APK files to local LupoHack data."
            elif app_action == "O":
                operation, phrase = "app_launch", f"LAUNCH {serial} {package}"
                message = "Open this application visibly on the device."
            elif app_action == "S":
                operation, phrase = "app_stop", f"STOP APP {serial} {package}"
                message = "Force-stop this package's process."
            elif app_action == "R":
                operation, phrase = "app_restart", f"RESTART APP {serial} {package}"
                message = "Force-stop and relaunch this package."
            else:
                emit({"status": "CANCELLED", "reason": "No application action selected."})
                return
            if _android_confirmation(message, phrase):
                if app_action == "U":
                    data = android_lab.uninstall_app(serial, package, confirmed=True)
                elif app_action == "E":
                    data = android_lab.extract_apks(serial, package, confirmed=True)
                elif app_action == "O":
                    data = android_lab.launch_app(serial, package)
                elif app_action == "S":
                    data = android_lab.stop_app(serial, package, confirmed=True)
                else:
                    data = android_lab.restart_app(serial, package, confirmed=True)
                save("android_lab", operation, f"{serial}:{package}", data)
            else:
                emit({"status": "CANCELLED", "serial": serial, "package": package})
    elif action == "8":
        if not _android_authorized():
            emit({"status": "CANCELLED"})
            return
        serial = android_lab.resolve_device()
        if _android_confirmation(
            "Normal reboot interrupts device activity; it does not wipe data.", f"REBOOT {serial}"
        ):
            data = android_lab.reboot_device(serial, confirmed=True)
            save("android_lab", "reboot", serial, data)
        else:
            emit({"status": "CANCELLED", "serial": serial})


def _browse_inventory() -> bool:
    query = _prompt("Search text (Enter for all): ")
    if query.upper() == "Q":
        return True
    if query == "0":
        return False
    category = _prompt(
        "Category (Reconnaissance / Web Security / Lab Frameworks / Development Utilities; Enter for all): "
    )
    if category.upper() == "Q":
        return True
    if category == "0":
        return False
    status = _prompt("State [all/available/missing] (Enter=all): ").lower() or "all"
    if status.upper() == "Q":
        return True
    if status == "0":
        return False
    page = 1
    while True:
        result = tool_inventory(
            query=query, category=category, status=status, page=page, page_size=2
        )
        summary = result["summary"]
        print(
            "\n"
            + status_text(
                f"External tools: {summary['external_tools_total']} total; "
                f"{summary['available_on_path']} found on PATH; "
                f"{summary['missing_from_path']} not found.",
                "info",
            )
        )
        categories = summary["categories_with_available_tools"]
        print(
            status_text(
                "Categories with tools found: " + (", ".join(categories) if categories else "none"),
                "info",
            )
        )
        print(
            paint(
                f"Page {result['page']} of {result['total_pages']} ({result['total_matching']} matching)",
                "amber",
                bold=True,
            )
        )
        for row in result["items"]:
            location = row["executable"] or "not found on PATH"
            state_color = "green" if row["status"] == "AVAILABLE" else "yellow"
            category_gap = " " * max(1, 24 - len(row["category"]))
            name_gap = " " * max(1, 20 - len(row["name"]))
            print(
                f"  {paint(row['category'], 'silver')}{category_gap}"
                f"{paint(row['name'], 'white', bold=True)}{name_gap}"
                f"{paint(row['status'], state_color, bold=True)}: {location}"
            )
        print(
            status_text(
                "Presence check only; executable version, configuration, and readiness are not verified.",
                "warning",
            )
        )
        if result["total_pages"] == 1:
            return False
        nav = _prompt("[N] next page [P] previous page [B] back: ").upper()
        if nav == "N" and page < result["total_pages"]:
            page += 1
        elif nav == "P" and page > 1:
            page -= 1
        else:
            return nav == "Q"
    return False


def _run_action(category: str, action: str, save, emit) -> None:
    if category == "1":
        value = _prompt("Domain or username: ")
        if action == "1":
            save("osint", "dns", value, dns_records(value))
        elif action == "2":
            save("osint", "rdap", value, rdap_lookup(value))
        else:
            save("osint", "username", value, search_username(value))
    elif category == "2":
        host = _prompt("Host: ")
        if action == "1":
            save("network", "dns", host, dns_lookup(host))
            return
        port = 443 if action == "3" else int(_prompt("Port: "))
        if not 1 <= port <= 65535:
            raise ValueError("Port must be between 1 and 65535.")
        from lupohack.cli import _validate_network_scope

        host = _validate_network_scope(host)
        confirmation = _prompt(f"Confirm authorization for {host}:{port}. Type YES: ")
        if confirmation != "YES":
            print(status_text("Cancelled; no network connection was attempted.", "warning"))
            return
        data = tcp_check(host, port) if action == "2" else inspect_tls(host, port)
        operation = "tcp" if action == "2" else "tls"
        save("network", operation, f"{host}:{port}", data)
    elif category == "3":
        url = _prompt("URL: ")
        if _prompt("Confirm authorization to inspect this service. Type YES: ") == "YES":
            save("web_security", "inspect", url, inspect_url(url))
        else:
            print(status_text("Cancelled; no HTTP request was made.", "warning"))
    elif category == "4":
        first = _prompt("File path: ")
        if action == "1":
            save("file_analysis", "hash", first, file_info(first))
        else:
            second = _prompt("Second file path: ")
            save("file_analysis", "compare", f"{first} <> {second}", compare_files(first, second))
    elif category == "5":
        if action == "1":
            return _browse_inventory()
        elif action == "2":
            emit(check_all())
        elif action == "3":
            name = _prompt(f"Tool ({', '.join(CATALOG)}): ").lower()
            emit(inspect_tool(name))
        elif action == "4":
            name = _prompt(
                "Tool name (Sherlock supports guided install; others show instructions): "
            ).lower()
            plan = installation_plan(name)
            emit(plan)
            if plan["status"] == "INSTALLER_AVAILABLE":
                phrase = f"INSTALL {name}"
                confirmed = _prompt(f"Confirm local system change by typing {phrase}: ") == phrase
                emit(install_selected(name, confirmed=confirmed))
        elif action == "5":
            name = _prompt("Local application [zap/metasploit]: ").lower()
            if name not in {"zap", "metasploit"}:
                raise ValueError("Choose zap or metasploit.")
            confirmed = (
                _prompt(f"Type OPEN {name} to launch the local application: ") == f"OPEN {name}"
            )
            emit(launch_tool(name, confirmed=confirmed))
        elif action == "6":
            profile = _prompt("Plan [core/full]: ").lower()
            if profile == "core":
                emit(
                    {
                        "profile": "Core",
                        "command": "python -m pip install -e .",
                        "includes": "LupoHack and dnspython",
                        "external_tools_installed": False,
                    }
                )
            elif profile == "full":
                emit(
                    {
                        "profile": "Full Toolkit plan; nothing installed",
                        "tools": [installation_plan(name) for name in CATALOG],
                    }
                )
            else:
                raise ValueError("Choose core or full.")
        elif action == "7":
            print(
                "Use an isolated lab: an analysis VM and a deliberately vulnerable target VM "
                "on a host-only network with no Internet bridge. LupoHack does not run exploits "
                "or launch Metasploit modules. See docs/LABORATORY.md."
            )
    elif category == "6":
        if action == "1":
            rows = history()
            emit(rows)
            print(f"{len(rows)} local history record(s).")
        elif action == "2":
            result_id = _prompt("Result ID: ")
            row = next((entry for entry in history() if entry.get("id") == result_id), None)
            if row is None:
                raise ValueError("Report not found.")
            emit(row)
        elif action == "3":
            result_id = _prompt("Result ID: ")
            row = next((entry for entry in history() if entry.get("id") == result_id), None)
            if row is None:
                raise ValueError("Report not found.")
            destination = _prompt("Export path (.json, .csv, or .txt): ")
            export_result(row, destination)
            print(f"Exported: {destination}")
        else:
            if _prompt(f"Delete local history in {data_dir()}/history? Type DELETE: ") == "DELETE":
                print(f"Records deleted: {clear_history()}")
            else:
                print(status_text("Cancelled; history was preserved.", "warning"))
    elif category == "7":
        if action == "1":
            emit(diagnostics())
        elif action == "2":
            emit({"path": str(config_path()), "config": load_config()})
        elif action == "3":
            key = _prompt("Configuration key: ")
            raw_value = _prompt('Value as JSON (e.g. ["lab.example"]): ')
            emit({"path": str(config_path()), "config": set_config_value(key, raw_value)})
        else:
            print(_MENU_HELP)
    elif category == "8":
        _android_menu(action, save, emit)
    elif category == "9":
        if action == "1":
            result = run_local_simulation()
            for row in result["attack_visualization"]:
                color = "green" if row["outcome"] == "SUCCESS" else "yellow"
                attempt_label = f"Attempt {row['attempt']:02d}"
                print(
                    f"{paint(attempt_label, 'amber', bold=True)} "
                    f"{paint(row['outcome'], color, bold=True)}  [SIMULATED / LOOPBACK]"
                )
            save(
                "social_auth_lab",
                "local_authentication_simulation",
                "127.0.0.1 synthetic test server",
                result,
            )
        elif action == "2":
            result = audit_synthetic_password_policy()
            save("social_auth_lab", "synthetic_password_policy_audit", "synthetic accounts", result)
        elif action == "3":
            emit(read_security_events())
        else:
            print(status_text(_SOCIAL_LAB_HELP, "warning"))


def menu(save, emit) -> int:
    """Run the interactive category menu; ``save`` and ``emit`` reuse CLI services."""
    print(render_banner())
    terminal_width = shutil.get_terminal_size((80, 24)).columns
    while True:
        print(
            "\n" + section_title("LupoHack Operations", "Select a module  |  Authorized use only")
        )
        for key, (title, description, _options) in CATEGORIES.items():
            prefix = f"[{key}] {title}"
            if terminal_width < 68:
                print(paint(prefix, "gold", bold=True))
                for line in textwrap.wrap(description, width=max(20, terminal_width - 6)):
                    print(paint("   " + line, "silver"))
            else:
                spacer = " " * max(1, 30 - len(prefix))
                print(f"{paint(prefix, 'gold', bold=True)}{spacer}{paint(description, 'silver')}")
        print(paint("[0] Exit", "red", bold=True))
        choice = _prompt("Select category [H help / Q quit]: ").upper()
        if choice in {"0", "Q"}:
            print(status_text("Goodbye.", "info"))
            return 0
        if choice == "H":
            print(status_text(_MENU_HELP, "info"))
            continue
        if choice not in CATEGORIES:
            print(status_text("Invalid category.", "warning"))
            continue

        while True:
            title, description, options = CATEGORIES[choice]
            print("\n" + section_title(title, description))
            for action, label in options:
                print(f"{paint(f'[{action}]', 'gold', bold=True)} {label}")
            print(paint("[B] Back  [0] Main menu  [H] Help  [Q] Quit", "graphite"))
            action = _prompt("Select an option: ").upper()
            if action == "Q":
                print(status_text("Goodbye.", "info"))
                return 0
            if action in {"B", "0"}:
                break
            if action == "H":
                print(description + "\n" + _MENU_HELP)
                continue
            if action == "R" and choice == "5":
                try:
                    if _browse_inventory():
                        print(status_text("Goodbye.", "info"))
                        return 0
                except (ValueError, OSError, TimeoutError) as exc:
                    print(status_text(str(exc), "error"))
                continue
            if action not in {key for key, _ in options}:
                print(status_text("Invalid option.", "warning"))
                continue
            try:
                should_quit = _run_action(choice, action, save, emit)
            except (ValueError, OSError, TimeoutError, json.JSONDecodeError) as exc:
                print(status_text(str(exc), "error"))
                should_quit = False
            if should_quit:
                print(status_text("Goodbye.", "info"))
                return 0
            navigation = _prompt(
                "Press Enter to continue, B back, 0 main menu, H help, or Q quit: "
            ).upper()
            if navigation == "Q":
                print(status_text("Goodbye.", "info"))
                return 0
            if navigation in {"B", "0"}:
                break
            if navigation == "H":
                print(description + "\n" + _MENU_HELP)
