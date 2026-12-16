"""LupoHack CLI; direct commands and the menu share the same services."""

from __future__ import annotations

import argparse
import sys
from getpass import getpass
from pathlib import Path

from lupohack import __version__
from lupohack.config import config_path, load_config, set_config_value
from lupohack.console import prompt_text, render_json, status_text
from lupohack.core.export import export_result
from lupohack.core.results import Result
from lupohack.core.store import clear_history, data_dir, history, save_result
from lupohack.core.validation import validate_adb_endpoint, validate_ip_or_host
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


def _emit(obj, output=None):
    if isinstance(obj, (dict, list, tuple)):
        print(render_json(obj))
    else:
        print(obj)
    if output:
        row = (
            obj
            if isinstance(obj, dict) and "module" in obj
            else {
                "module": "cli",
                "operation": "result",
                "status": "SUCCESS",
                "summary": "Operation result",
                "findings": [obj] if isinstance(obj, dict) else [],
                "metadata": obj if isinstance(obj, dict) else {"text": str(obj)},
            }
        )
        export_result(row, output)
        print(status_text(f"Exported: {output}", "success"))


def _save(module, operation, target, data, output=None):
    raw_status = data.get("status")
    status = (
        raw_status
        if raw_status in {"SUCCESS", "PARTIAL", "FAILED", "CANCELLED", "SKIPPED"}
        else "SKIPPED"
        if raw_status == "UNAVAILABLE"
        else "SUCCESS"
    )
    summary = {
        "FAILED": f"Operation {operation} failed.",
        "CANCELLED": f"Operation {operation} was cancelled.",
        "PARTIAL": f"Operation {operation} completed with partial results.",
        "SKIPPED": f"Operation {operation} was skipped because the required integration is unavailable.",
    }.get(status, f"Operation {operation} completed.")
    r = Result(
        module=module,
        operation=operation,
        target=target,
        summary=summary,
        findings=[data],
        status=status,
    )
    path = save_result(r)
    _emit(r.to_dict(), output)
    print(status_text(f"Local history: {path}", "info"))


def _validate_network_scope(target):
    host = validate_ip_or_host(target)
    allowed = load_config()["allowed_targets"]
    if allowed and host not in allowed:
        raise ValueError(
            "Target is not in the configured allowed_targets list; operation not started."
        )
    return host


def _add_android_device_arguments(parser, required=False, authorized=True):
    parser.add_argument(
        "-s",
        "--serial",
        required=required,
        help="Explicit ADB device serial (otherwise use the selected device).",
    )
    if authorized:
        parser.add_argument(
            "--authorized",
            action="store_true",
            help="Confirm that you own or are explicitly authorized to manage this device.",
        )


def build_parser():
    p = argparse.ArgumentParser(
        prog="lupohack",
        description="LupoHack — local defensive security toolkit",
        epilog="Use only on assets and data you are authorized to access.",
    )
    p.add_argument("--version", action="version", version=f"LupoHack {__version__}")
    sub = p.add_subparsers(dest="command")
    sub.add_parser("diagnostics", help="Diagnose the environment and dependencies")
    t = sub.add_parser("tools", help="Unified external tool manager")
    tsub = t.add_subparsers(dest="tool_action")
    tsub.add_parser("check", help="Check all dependencies")
    inventory = tsub.add_parser(
        "inventory", help="Fast categorized inventory; checks presence without running tools"
    )
    inventory.add_argument("--query", default="", help="Search name, purpose, or category")
    inventory.add_argument("--category", default="", help="Exact category name")
    inventory.add_argument("--status", choices=["all", "available", "missing"], default="all")
    inventory.add_argument("--page", type=int, default=1)
    inventory.add_argument("--page-size", type=int, default=8)
    tq = tsub.add_parser("show", help="Inspect a dependency")
    tq.add_argument("name", choices=list(CATALOG))
    tq = tsub.add_parser("install", help="Show instructions or install with explicit confirmation")
    tq.add_argument("name", choices=list(CATALOG))
    tq.add_argument(
        "--execute",
        action="store_true",
        help="Request confirmation and run only a supported installer",
    )
    tq = tsub.add_parser("launch", help="Launch ZAP or Metasploit locally after confirmation")
    tq.add_argument("name", choices=["zap", "metasploit"])
    tq = tsub.add_parser("setup", help="Show the Core or Full Toolkit setup plan")
    tq.add_argument(
        "--full", action="store_true", help="Include setup plans for optional external tools"
    )
    android = sub.add_parser("android", help="Authorized Android Lab via optional ADB/scrcpy")
    asub = android.add_subparsers(dest="android_action", required=True)
    asub.add_parser("environment", help="Detect Termux, ADB and scrcpy availability")
    asub.add_parser("devices", help="List ADB-visible device states without selecting one")
    captures = asub.add_parser("captures", help="List screenshots saved locally by LupoHack")
    captures.add_argument("--serial", help="Filter by an exact device serial")
    server = asub.add_parser("server", help="Start, stop or restart the local ADB server")
    server.add_argument("action", choices=["start", "stop", "restart"])
    select = asub.add_parser("select", help="Select and persist one currently authorized device")
    select.add_argument("serial")
    pair = asub.add_parser("pair", help="Pair with a user-displayed Wireless debugging code")
    pair.add_argument("host")
    pair.add_argument("port", type=int)
    pair.add_argument("--authorized", action="store_true")
    connect = asub.add_parser("connect", help="Connect to a known authorized ADB endpoint")
    connect.add_argument("host")
    connect.add_argument("port", type=int)
    connect.add_argument("--authorized", action="store_true")
    disconnect = asub.add_parser("disconnect", help="Disconnect one or all ADB TCP/IP transports")
    disconnect.add_argument("--host")
    disconnect.add_argument("--port", type=int)
    disconnect.add_argument("--all", action="store_true", help="Disconnect all TCP/IP transports")
    disconnect.add_argument("--authorized", action="store_true")
    tcpip = asub.add_parser("tcpip", help="Enable legacy ADB TCP/IP mode on a selected device")
    _add_android_device_arguments(tcpip)
    tcpip.add_argument("port", type=int)
    usb = asub.add_parser("usb", help="Ask a selected device to return to USB ADB mode")
    _add_android_device_arguments(usb)
    info = asub.add_parser("info", help="Read selected device properties and diagnostics")
    _add_android_device_arguments(info)
    info.add_argument("-o", "--output")
    screenshot = asub.add_parser("screenshot", help="Capture the visible device screen locally")
    _add_android_device_arguments(screenshot)
    mirror = asub.add_parser("mirror", help="Open an optional, visible scrcpy control window")
    _add_android_device_arguments(mirror)
    mirror.add_argument("--max-size", type=int, default=1280)
    mirror.add_argument("--max-fps", type=int, default=30)
    shell = asub.add_parser("shell", help="Open a confirmed command-by-command ADB shell")
    _add_android_device_arguments(shell)
    shell.add_argument(
        "--command", dest="shell_command", help="Run one remote-shell command instead of a session"
    )
    apps = asub.add_parser("apps", help="Manage applications on one selected device")
    appsub = apps.add_subparsers(dest="app_action", required=True)
    app_list = appsub.add_parser("list", help="List third-party packages (or all with --all)")
    _add_android_device_arguments(app_list)
    app_list.add_argument("--all", action="store_true", help="Include system packages")
    for action in (
        "install",
        "uninstall",
        "extract",
        "launch",
        "stop",
        "restart",
        "info",
        "state",
    ):
        app = appsub.add_parser(action)
        if action == "install":
            app.add_argument("path", help="Path to a local APK file")
        else:
            app.add_argument("package", help="Exact Android package identifier")
        _add_android_device_arguments(app)
    power = asub.add_parser("power", help="Confirmed device power operations")
    powersub = power.add_subparsers(dest="power_action", required=True)
    reboot = powersub.add_parser("reboot", help="Reboot normally (does not wipe data)")
    _add_android_device_arguments(reboot)
    social_lab = sub.add_parser(
        "social-lab",
        help="Synthetic authentication simulator; loopback-only, no live social services",
    )
    social_sub = social_lab.add_subparsers(dest="social_action", required=True)
    social_sub.add_parser(
        "run", help="Run bounded synthetic auth, rate-limit and lockout simulations"
    )
    social_sub.add_parser("audit", help="Audit password policy for fixed synthetic accounts")
    social_sub.add_parser("events", help="Show local sanitized simulation events")
    o = sub.add_parser("osint", help="Public DNS and RDAP lookups")
    osub = o.add_subparsers(dest="action", required=True)
    for act in ("dns", "rdap", "username"):
        q = osub.add_parser(act)
        q.add_argument("value", help="Domain for DNS/RDAP or username for Sherlock")
        q.add_argument("-o", "--output")
    n = sub.add_parser("network", help="Basic network diagnostics")
    nsub = n.add_subparsers(dest="action", required=True)
    q = nsub.add_parser("dns")
    q.add_argument("host")
    q.add_argument("-o", "--output")
    q = nsub.add_parser("tcp")
    q.add_argument("host")
    q.add_argument("port", type=int)
    q.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm that you are authorized to test the target",
    )
    q.add_argument("-o", "--output")
    q = nsub.add_parser("tls", help="Inspect one authorized TLS endpoint and its certificate")
    q.add_argument("host")
    q.add_argument("--port", type=int, default=443)
    q.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm that you are authorized to connect to this target",
    )
    q.add_argument("-o", "--output")
    w = sub.add_parser("web", help="Inspect HTTP(S) headers on public destinations")
    w.add_argument("url")
    w.add_argument("--authorized", action="store_true")
    w.add_argument("-o", "--output")
    f = sub.add_parser("files", help="Local file hashes and metadata")
    fsub = f.add_subparsers(dest="action", required=True)
    q = fsub.add_parser("hash")
    q.add_argument("path")
    q.add_argument("--algorithm", choices=["sha256", "sha512", "sha1", "md5"], default="sha256")
    q.add_argument("-o", "--output")
    q = fsub.add_parser("compare")
    q.add_argument("first")
    q.add_argument("second")
    q.add_argument("--algorithm", choices=["sha256", "sha512", "sha1", "md5"], default="sha256")
    q.add_argument("-o", "--output")
    r = sub.add_parser("reports", help="View or clear history and export results")
    rsub = r.add_subparsers(dest="action", required=True)
    q = rsub.add_parser("list")
    q.add_argument("--module")
    q = rsub.add_parser("show")
    q.add_argument("id")
    rsub.add_parser("clear")
    q = rsub.add_parser("export")
    q.add_argument("id")
    q.add_argument("path")
    c = sub.add_parser("config", help="Validated local configuration")
    csub = c.add_subparsers(dest="config_action")
    csub.add_parser("show", help="Show the effective configuration")
    cq = csub.add_parser("set", help="Update a validated field; value must be JSON")
    cq.add_argument("key")
    cq.add_argument("value")
    csub.add_parser("path", help="Show the configuration path")
    return p


def _typed_confirmation(message: str, phrase: str) -> bool:
    try:
        return input(prompt_text(f"{message} Type {phrase} to continue: ")).strip() == phrase
    except (EOFError, KeyboardInterrupt):
        return False


def _android_authorized(args) -> None:
    if not getattr(args, "authorized", False):
        raise ValueError(
            "This device operation requires --authorized for a device you own or are authorized to manage."
        )


def _android_record(operation: str, target: str, data: dict, output=None) -> None:
    _save("android_lab", operation, target, data, output)


def _android_shell_session(serial: str) -> None:
    print(
        status_text(
            f"Connected shell target: {serial}. Commands run on the selected Android device. "
            "History is memory-only. Each command runs in a fresh remote shell. "
            "Commands can change device data. Type help for controls.",
            "info",
        )
    )
    commands = []
    while True:
        try:
            command = input(prompt_text(f"android[{serial}]$ ")).strip()
        except (EOFError, KeyboardInterrupt):
            print(status_text("Shell session closed.", "info"))
            return
        if not command:
            continue
        lowered = command.lower()
        if lowered in {"exit", "quit"}:
            print(status_text("Shell session closed.", "info"))
            return
        if lowered == "help":
            print(
                status_text(
                    "Enter an ADB shell command. Local controls: help, history, clear, exit.",
                    "info",
                )
            )
            continue
        if lowered == "history":
            for index, item in enumerate(commands, 1):
                print(f"{index}: {item}")
            continue
        if lowered == "clear":
            print("\033[2J\033[H", end="", flush=True)
            continue
        commands.append(command)
        try:
            result = android_lab.device_shell(serial, command)
        except (ValueError, OSError, RuntimeError) as exc:
            print(status_text(str(exc), "error"))
            continue
        if result.get("stdout"):
            print(result["stdout"], end="" if result["stdout"].endswith("\n") else "\n")
        if result.get("stderr"):
            print(result["stderr"], file=sys.stderr)
        if result.get("error"):
            print(status_text(str(result["error"]), "error"), file=sys.stderr)


def _run_android(args) -> None:
    action = args.android_action
    if action == "environment":
        _emit(android_lab.inspect_android_environment())
    elif action == "devices":
        _emit(android_lab.list_devices())
    elif action == "captures":
        _android_record(
            "list_captures", args.serial or "all devices", android_lab.list_captures(args.serial)
        )
    elif action == "server":
        if args.action in {"stop", "restart"}:
            phrase = f"{args.action.upper()} ADB SERVER"
            if not _typed_confirmation(
                "This affects every local application using this ADB server.", phrase
            ):
                _emit({"status": "CANCELLED", "action": args.action})
                return
        data = android_lab.server_action(args.action)
        _android_record(f"server_{args.action}", "local ADB server", data)
    elif action == "select":
        data = android_lab.select_device(args.serial)
        _android_record("select_device", args.serial, data)
    elif action == "pair":
        _android_authorized(args)
        endpoint = validate_adb_endpoint(args.host, args.port)
        phrase = f"PAIR {endpoint}"
        if not _typed_confirmation(
            "Pair only with the endpoint and code shown on the Android device.", phrase
        ):
            _emit({"status": "CANCELLED", "endpoint": endpoint})
            return
        try:
            code = getpass("Android Wireless debugging pairing code (input hidden): ")
        except (EOFError, KeyboardInterrupt):
            _emit({"status": "CANCELLED", "endpoint": endpoint})
            return
        data = android_lab.pair_device(args.host, args.port, code)
        _android_record("pair", endpoint, data)
    elif action == "connect":
        _android_authorized(args)
        endpoint = validate_adb_endpoint(args.host, args.port)
        if not _typed_confirmation(
            f"Connect to the known ADB endpoint {endpoint}.", f"CONNECT {endpoint}"
        ):
            _emit({"status": "CANCELLED", "endpoint": endpoint})
            return
        data = android_lab.connect_device(args.host, args.port)
        _android_record("connect", endpoint, data)
    elif action == "disconnect":
        _android_authorized(args)
        if args.all:
            if args.host is not None or args.port is not None:
                raise ValueError("Use --all or a specific --host/--port endpoint, not both.")
            if not _typed_confirmation(
                "This disconnects every TCP/IP ADB transport (USB devices remain attached).",
                "DISCONNECT ALL ADB TCPIP",
            ):
                _emit({"status": "CANCELLED"})
                return
            data = android_lab.disconnect_device()
            target = "all TCP/IP transports"
        else:
            if args.host is None or args.port is None:
                raise ValueError("Provide --host and --port, or use --all.")
            endpoint = validate_adb_endpoint(args.host, args.port)
            data = android_lab.disconnect_device(args.host, args.port)
            target = endpoint
        _android_record("disconnect", target, data)
    elif action == "tcpip":
        _android_authorized(args)
        serial = android_lab.resolve_device(args.serial)
        phrase = f"ENABLE ADB TCPIP {serial} {args.port}"
        if not _typed_confirmation(
            "This changes the device ADB transport and may expose a listening port on the network.",
            phrase,
        ):
            _emit({"status": "CANCELLED", "serial": serial})
            return
        data = android_lab.tcpip_mode(serial, args.port)
        _android_record("tcpip", serial, data)
    elif action == "usb":
        _android_authorized(args)
        serial = android_lab.resolve_device(args.serial)
        if not _typed_confirmation("Request USB ADB transport mode.", f"ADB USB {serial}"):
            _emit({"status": "CANCELLED", "serial": serial})
            return
        data = android_lab.usb_mode(serial)
        _android_record("usb_mode", serial, data)
    elif action == "info":
        _android_authorized(args)
        data = android_lab.device_info(args.serial)
        _android_record("device_info", data["serial"], data, args.output)
    elif action == "screenshot":
        _android_authorized(args)
        serial = android_lab.resolve_device(args.serial)
        if not _typed_confirmation(
            "Capture the current visible device screen to local storage only.",
            f"CAPTURE SCREEN {serial}",
        ):
            _emit({"status": "CANCELLED", "serial": serial})
            return
        data = android_lab.capture_screenshot(serial)
        _android_record("screenshot", serial, data)
    elif action == "mirror":
        _android_authorized(args)
        serial = android_lab.resolve_device(args.serial)
        if not _typed_confirmation(
            "Open a visible scrcpy window; audio forwarding is disabled.", f"START MIRROR {serial}"
        ):
            _emit({"status": "CANCELLED", "serial": serial})
            return
        data = android_lab.mirror_device(serial, args.max_size, args.max_fps)
        _android_record("mirror", serial, data)
    elif action == "shell":
        _android_authorized(args)
        serial = android_lab.resolve_device(args.serial)
        command = args.shell_command
        phrase = f"RUN SHELL {serial}" if command else f"OPEN SHELL {serial}"
        if not _typed_confirmation(
            "ADB shell commands execute on the device and may change or delete data.", phrase
        ):
            _emit({"status": "CANCELLED", "serial": serial})
            return
        if command:
            data = android_lab.device_shell(serial, command)
            _emit(data)
        else:
            _android_shell_session(serial)
    elif action == "apps":
        _android_authorized(args)
        serial = android_lab.resolve_device(args.serial)
        app_action = args.app_action
        if app_action == "list":
            data = android_lab.list_apps(serial, args.all)
        elif app_action == "install":
            name = Path(args.path).name
            if not _typed_confirmation(
                f"Install local APK {args.path!r} on {serial}.", f"INSTALL {serial} {name}"
            ):
                _emit({"status": "CANCELLED", "serial": serial})
                return
            data = android_lab.install_apk(serial, args.path, confirmed=True)
        elif app_action == "uninstall":
            phrase = f"UNINSTALL {serial} {args.package}"
            if not _typed_confirmation(
                "Uninstall the named package; app data may be affected.", phrase
            ):
                _emit({"status": "CANCELLED", "serial": serial, "package": args.package})
                return
            data = android_lab.uninstall_app(serial, args.package, confirmed=True)
        elif app_action == "extract":
            phrase = f"EXTRACT APK {serial} {args.package}"
            if not _typed_confirmation(
                "Copy only this package's APK files to local LupoHack data.", phrase
            ):
                _emit({"status": "CANCELLED", "serial": serial, "package": args.package})
                return
            data = android_lab.extract_apks(serial, args.package, confirmed=True)
        elif app_action == "launch":
            phrase = f"LAUNCH {serial} {args.package}"
            if not _typed_confirmation(
                "Open the selected application visibly on the device.", phrase
            ):
                _emit({"status": "CANCELLED", "serial": serial, "package": args.package})
                return
            data = android_lab.launch_app(serial, args.package)
        elif app_action == "info":
            data = android_lab.app_info(serial, args.package)
        elif app_action == "state":
            data = android_lab.app_state(serial, args.package)
        elif app_action == "restart":
            phrase = f"RESTART APP {serial} {args.package}"
            if not _typed_confirmation("Force-stop and relaunch the selected application.", phrase):
                _emit({"status": "CANCELLED", "serial": serial, "package": args.package})
                return
            data = android_lab.restart_app(serial, args.package, confirmed=True)
        else:
            phrase = f"STOP APP {serial} {args.package}"
            if not _typed_confirmation("Force-stop the selected application's process.", phrase):
                _emit({"status": "CANCELLED", "serial": serial, "package": args.package})
                return
            data = android_lab.stop_app(serial, args.package, confirmed=True)
        _android_record(
            f"app_{app_action}",
            f"{serial}:{getattr(args, 'package', getattr(args, 'path', ''))}",
            data,
        )
    elif action == "power":
        _android_authorized(args)
        serial = android_lab.resolve_device(args.serial)
        if not _typed_confirmation(
            "Reboot interrupts device activity; this uses normal reboot only and does not wipe data.",
            f"REBOOT {serial}",
        ):
            _emit({"status": "CANCELLED", "serial": serial})
            return
        data = android_lab.reboot_device(serial, confirmed=True)
        _android_record("reboot", serial, data)


def run(args):
    if args.command == "diagnostics":
        _emit(diagnostics())
    elif args.command == "android":
        _run_android(args)
    elif args.command == "social-lab":
        if args.social_action == "run":
            result = run_local_simulation()
            _save(
                "social_auth_lab",
                "local_authentication_simulation",
                "127.0.0.1 synthetic test server",
                result,
            )
        elif args.social_action == "audit":
            result = audit_synthetic_password_policy()
            _save(
                "social_auth_lab", "synthetic_password_policy_audit", "synthetic accounts", result
            )
        else:
            _emit(read_security_events())
    elif args.command == "tools":
        action = args.tool_action
        if action in (None, "check"):
            _emit(check_all())
        elif action == "inventory":
            _emit(
                tool_inventory(
                    query=args.query,
                    category=args.category,
                    status=args.status,
                    page=args.page,
                    page_size=args.page_size,
                )
            )
        elif action == "show":
            _emit(inspect_tool(args.name))
        elif action == "install":
            plan = installation_plan(args.name)
            if args.execute and plan["status"] == "INSTALLER_AVAILABLE":
                print(render_json(plan))
                phrase = f"INSTALL {args.name}"
                confirmed = (
                    input(
                        prompt_text(
                            f"This installation may modify your system and requires {plan['privileges']}. Type {phrase} to confirm: "
                        )
                    ).strip()
                    == phrase
                )
                _emit(install_selected(args.name, confirmed=confirmed))
            else:
                _emit(plan)
        elif action == "setup":
            if args.full:
                _emit(
                    {
                        "profile": "Full Toolkit plan (no installation started)",
                        "core": {
                            "command": "python -m pip install -e .",
                            "includes": "LupoHack and the dnspython dependency",
                        },
                        "optional_tools": [installation_plan(name) for name in CATALOG],
                    }
                )
            else:
                _emit(
                    {
                        "profile": "Core",
                        "command": "python -m pip install -e .",
                        "includes": "LupoHack and dnspython",
                        "external_tools": "Core setup does not install optional tools. Check current availability with `lupohack tools check`.",
                    }
                )
        elif action == "launch":
            info = inspect_tool(args.name)
            print(render_json(info))
            phrase = f"OPEN {args.name}"
            confirmed = (
                input(
                    prompt_text(
                        f"This only launches the local application; it does not run scans or exploits. Type {phrase}: "
                    )
                ).strip()
                == phrase
            )
            _emit(launch_tool(args.name, confirmed=confirmed))
    elif args.command == "config":
        action = args.config_action
        if action == "path":
            print(config_path())
        elif action == "set":
            _emit({"path": str(config_path()), "config": set_config_value(args.key, args.value)})
        else:
            _emit({"path": str(config_path()), "config": load_config()})
    elif args.command == "osint":
        if args.action == "dns":
            data = dns_records(args.value)
        elif args.action == "rdap":
            data = rdap_lookup(args.value)
        else:
            data = search_username(args.value)
        _save("osint", args.action, args.value, data, args.output)
    elif args.command == "network":
        if args.action == "dns":
            data = dns_lookup(args.host)
            _save("network", "dns", args.host, data, args.output)
        elif args.action == "tcp":
            if not args.authorized:
                raise ValueError(
                    "Operation cancelled. Use --authorized only if you have explicit authorization for this target."
                )
            host = _validate_network_scope(args.host)
            data = tcp_check(host, args.port)
            _save("network", "tcp", f"{host}:{args.port}", data, args.output)
        elif args.action == "tls":
            if not args.authorized:
                raise ValueError(
                    "Operation cancelled. Use --authorized only if you have explicit authorization for this target."
                )
            host = _validate_network_scope(args.host)
            data = inspect_tls(host, args.port)
            _save("network", "tls", f"{host}:{args.port}", data, args.output)
    elif args.command == "web":
        if not args.authorized:
            raise ValueError(
                "Operation cancelled. Use --authorized only if you have explicit authorization."
            )
        data = inspect_url(args.url)
        _save("web_security", "inspect", args.url, data, args.output)
    elif args.command == "files":
        data = (
            file_info(args.path, (args.algorithm,))
            if args.action == "hash"
            else compare_files(args.first, args.second, args.algorithm)
        )
        _save(
            "file_analysis",
            args.action,
            args.path if args.action == "hash" else f"{args.first} <> {args.second}",
            data,
            args.output,
        )
    elif args.command == "reports":
        if args.action == "list":
            _emit(history(args.module))
        elif args.action == "clear":
            answer = (
                input(prompt_text(f"Delete all local history? ({data_dir()}/history) [y/N] "))
                .strip()
                .lower()
            )
            if answer == "y":
                print(status_text(f"Records deleted: {clear_history()}", "success"))
            else:
                print(status_text("Cancelled; history was preserved.", "warning"))
        else:
            rows = history()
            row = next((x for x in rows if x.get("id") == args.id), None)
            if row is None:
                raise ValueError("Report not found.")
            if args.action == "show":
                _emit(row)
            else:
                export_result(row, args.path)
                print(status_text(f"Exported: {args.path}", "success"))
    else:
        return menu()
    return 0


def menu():
    from lupohack.menu import menu as interactive_menu

    return interactive_menu(_save, _emit)


def main():
    parser = build_parser()
    try:
        return run(parser.parse_args())
    except KeyboardInterrupt:
        print("\n" + status_text("Operation cancelled by the user.", "warning"))
        return 130
    except (ValueError, OSError, TimeoutError) as e:
        print(status_text(str(e), "error"), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
