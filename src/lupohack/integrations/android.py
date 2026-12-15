"""Authorized Android Lab operations through the external Android Debug Bridge.

No PhoneSploit Pro code is used. ADB and scrcpy remain optional system tools.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from lupohack.config import load_config, save_config
from lupohack.core.store import data_dir
from lupohack.core.validation import (
    validate_adb_endpoint,
    validate_adb_serial,
    validate_android_package,
    validate_port,
)
from lupohack.integrations.process import run_binary_process, run_process

_TEXT_LIMIT = 1_000_000
_SCREENSHOT_LIMIT = 50_000_000
_EXTRACT_LIMIT = 200_000_000
_PACKAGE_PATH = re.compile(
    r"^/(?:data/app|system/app|system/priv-app|product/app|product/priv-app)/[A-Za-z0-9._+~=/-]+\.apk$"
)


def _safe_package_path(path: str) -> bool:
    return bool(_PACKAGE_PATH.fullmatch(path)) and ".." not in path.split("/")


def _text_result(argv: list[str], timeout: float = 30.0) -> dict:
    result = run_process(argv, timeout=timeout, max_output_bytes=_TEXT_LIMIT)
    return {
        "status": result.status,
        "returncode": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "error": result.error,
    }


def _adb(arguments: list[str], serial: str | None = None, timeout: float = 30.0) -> dict:
    """The only text-command entry point for ADB; inputs remain separate argv items."""
    executable = shutil.which("adb")
    if not executable:
        return {"status": "UNAVAILABLE", "error": "ADB was not found on PATH."}
    argv = [executable]
    if serial is not None:
        argv.extend(["-s", validate_adb_serial(serial)])
    argv.extend(str(arg) for arg in arguments)
    return _text_result(argv, timeout=timeout)


def _require_success(result: dict, context: str) -> dict:
    if result.get("status") != "SUCCESS":
        detail = result.get("stderr") or result.get("error") or result.get("status")
        raise RuntimeError(f"{context} failed: {detail}")
    return result


def inspect_android_environment() -> dict:
    """Report host/Termux and optional tool availability without starting ADB."""
    prefix = os.environ.get("PREFIX", "")
    home = os.environ.get("HOME", "")
    termux = bool(
        os.environ.get("TERMUX_VERSION")
        or "com.termux/files/usr" in prefix
        or "com.termux/files/home" in home
    )
    adb = shutil.which("adb")
    scrcpy = shutil.which("scrcpy")
    result = {
        "runtime": {
            "python_version": platform_python_version(),
            "python_supported": sys.version_info >= (3, 11),
            "os": sys.platform,
            "termux_detected": termux,
            "termux_version": os.environ.get("TERMUX_VERSION"),
        },
        "adb": {"status": "AVAILABLE" if adb else "MISSING", "path": adb, "version": None},
        "scrcpy": {
            "status": "AVAILABLE" if scrcpy else "MISSING",
            "path": scrcpy,
            "version": None,
        },
        "device_hardware_tested": False,
    }
    if adb:
        probe = _text_result([adb, "version"], timeout=5)
        result["adb"]["version"] = probe["stdout"].splitlines()[0] if probe["stdout"] else None
        result["adb"]["version_check_status"] = probe["status"]
    if scrcpy:
        probe = _text_result([scrcpy, "--version"], timeout=5)
        result["scrcpy"]["version"] = probe["stdout"].splitlines()[0] if probe["stdout"] else None
        result["scrcpy"]["version_check_status"] = probe["status"]
    return result


def platform_python_version() -> str:
    return sys.version.split()[0]


def parse_devices(output: str) -> list[dict]:
    """Parse `adb devices -l`, preserving unknown states and nonselectable serials."""
    states = {
        "device": "ONLINE",
        "unauthorized": "UNAUTHORIZED",
        "offline": "OFFLINE",
        "no permissions": "NO_PERMISSIONS",
    }
    devices = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.lower().startswith("list of devices attached"):
            continue
        fields = line.split()
        if len(fields) < 2:
            continue
        raw_serial, raw_state = fields[0], fields[1]
        if raw_state == "no" and len(fields) > 2 and fields[2] == "permissions":
            raw_state = "no permissions"
        try:
            serial = validate_adb_serial(raw_serial)
            selectable = True
        except (ValueError, TypeError):
            serial = raw_serial
            selectable = False
        descriptors = {}
        for item in fields[2:]:
            key, separator, value = item.partition(":")
            if separator:
                descriptors[key] = value
        if raw_serial.startswith("emulator-"):
            connection = "emulator"
        elif "usb" in descriptors:
            connection = "USB"
        elif re.fullmatch(r"(?:\[[0-9A-Fa-f:]+\]|[^:]+):[0-9]{1,5}", raw_serial):
            connection = "wireless_or_tcpip"
        else:
            connection = "unknown"
        devices.append(
            {
                "serial": serial,
                "state": states.get(raw_state, f"OTHER:{raw_state}"),
                "adb_state": raw_state,
                "connection": connection,
                "descriptors": descriptors,
                "selectable": selectable,
            }
        )
    return devices


def list_devices() -> dict:
    result = _adb(["devices", "-l"], timeout=10)
    if result["status"] != "SUCCESS":
        return {"status": result["status"], "error": result.get("stderr") or result.get("error")}
    devices = parse_devices(result["stdout"])
    states = {device["state"] for device in devices}
    connection_state = next(
        (
            state
            for state in ("ONLINE", "UNAUTHORIZED", "OFFLINE", "NO_PERMISSIONS")
            if state in states
        ),
        "DISCONNECTED" if not devices else "UNKNOWN",
    )
    return {
        "status": "SUCCESS",
        "connection_state": connection_state,
        "devices": devices,
        "pairing_required": "UNKNOWN: ADB cannot infer this without the device's Wireless debugging screen",
    }


def resolve_device(serial: str | None = None) -> str:
    """Return a currently ADB-authorized device; reject implicit multi-device choice."""
    listing = list_devices()
    if listing["status"] != "SUCCESS":
        raise ValueError(listing.get("error") or "ADB device discovery failed.")
    devices = listing["devices"]
    requested = validate_adb_serial(serial) if serial else load_config()["android_active_serial"]
    if requested is not None:
        row = next((device for device in devices if device["serial"] == requested), None)
        if row is None:
            raise ValueError(f"Device {requested} is not currently connected to ADB.")
        if row["state"] != "ONLINE" or not row["selectable"]:
            raise ValueError(
                f"Device {requested} is not authorized and online (state: {row['state']})."
            )
        return requested
    online = [device for device in devices if device["state"] == "ONLINE" and device["selectable"]]
    if len(online) == 1:
        return online[0]["serial"]
    if len(online) > 1:
        raise ValueError(
            "Multiple authorized devices are connected; select one with `android select` or --serial."
        )
    states = ", ".join(f"{item['serial']}={item['state']}" for item in devices) or "none"
    raise ValueError(f"No authorized, online ADB device is available (devices: {states}).")


def select_device(serial: str) -> dict:
    selected = validate_adb_serial(serial)
    resolved = resolve_device(selected)
    config = load_config()
    config["android_active_serial"] = resolved
    save_config(config)
    return {"status": "SUCCESS", "active_serial": resolved}


def server_action(action: str) -> dict:
    if action not in {"start", "stop", "restart"}:
        raise ValueError("Server action must be start, stop, or restart.")
    if action == "restart":
        stopped = _adb(["kill-server"], timeout=10)
        if stopped["status"] != "SUCCESS":
            return {
                "status": stopped["status"],
                "phase": "stop",
                "error": stopped.get("stderr") or stopped.get("error"),
            }
        started = _adb(["start-server"], timeout=15)
        return {
            "status": started["status"],
            "action": action,
            "stdout": started["stdout"],
            "error": started.get("stderr") or started.get("error"),
        }
    result = _adb(["start-server" if action == "start" else "kill-server"], timeout=15)
    return {
        "status": result["status"],
        "action": action,
        "stdout": result["stdout"],
        "error": result.get("stderr") or result.get("error"),
    }


def pair_device(host: str, port: int, code: str) -> dict:
    endpoint = validate_adb_endpoint(host, port)
    if not re.fullmatch(r"[0-9]{6}", code):
        raise ValueError("The Android Wireless debugging pairing code must be six digits.")
    result = _adb(["pair", endpoint, code], timeout=30)
    for key in ("stdout", "stderr", "error"):
        if result.get(key):
            result[key] = result[key].replace(code, "[REDACTED]")
    return {
        "status": result["status"],
        "endpoint": endpoint,
        "stdout": result.get("stdout"),
        "error": result.get("stderr") or result.get("error"),
    }


def connect_device(host: str, port: int) -> dict:
    endpoint = validate_adb_endpoint(host, port)
    result = _adb(["connect", endpoint], timeout=20)
    return {
        "status": result["status"],
        "endpoint": endpoint,
        "stdout": result.get("stdout"),
        "error": result.get("stderr") or result.get("error"),
    }


def disconnect_device(host: str | None = None, port: int | None = None) -> dict:
    if host is None and port is None:
        result = _adb(["disconnect"], timeout=15)
        endpoint = "all TCP/IP transports"
    elif host is not None and port is not None:
        endpoint = validate_adb_endpoint(host, port)
        result = _adb(["disconnect", endpoint], timeout=15)
    else:
        raise ValueError(
            "Provide both host and port, or neither to disconnect all TCP/IP transports."
        )
    return {
        "status": result["status"],
        "target": endpoint,
        "stdout": result.get("stdout"),
        "error": result.get("stderr") or result.get("error"),
    }


def tcpip_mode(serial: str, port: int) -> dict:
    selected = resolve_device(serial)
    result = _adb(["tcpip", str(validate_port(port))], serial=selected, timeout=15)
    return {
        "status": result["status"],
        "serial": selected,
        "port": port,
        "stdout": result.get("stdout"),
        "error": result.get("stderr") or result.get("error"),
    }


def usb_mode(serial: str) -> dict:
    selected = resolve_device(serial)
    result = _adb(["usb"], serial=selected, timeout=15)
    return {
        "status": result["status"],
        "serial": selected,
        "stdout": result.get("stdout"),
        "error": result.get("stderr") or result.get("error"),
    }


def _shell(serial: str, arguments: list[str], timeout: float = 15.0) -> dict:
    selected = resolve_device(serial)
    return _adb(["shell", *arguments], serial=selected, timeout=timeout)


def device_info(serial: str | None = None) -> dict:
    selected = resolve_device(serial)
    queries = {
        "manufacturer": ["getprop", "ro.product.manufacturer"],
        "model": ["getprop", "ro.product.model"],
        "android_version": ["getprop", "ro.build.version.release"],
        "sdk_version": ["getprop", "ro.build.version.sdk"],
        "build_fingerprint": ["getprop", "ro.build.fingerprint"],
        "architecture": ["getprop", "ro.product.cpu.abi"],
        "screen_resolution": ["wm", "size"],
        "battery_raw": ["dumpsys", "battery"],
        "storage_raw": ["df", "-h", "/data"],
        "memory_raw": ["cat", "/proc/meminfo"],
        "features_raw": ["pm", "list", "features"],
    }
    values = {}
    errors = {}
    for name, arguments in queries.items():
        result = _shell(selected, arguments, timeout=12)
        if result["status"] == "SUCCESS":
            values[name] = result["stdout"].strip()
        else:
            errors[name] = result.get("stderr") or result.get("error") or result["status"]
    features = [
        line.partition(":")[2].strip()
        for line in values.get("features_raw", "").splitlines()
        if line.startswith("feature:")
    ]
    battery = [
        line.strip()
        for line in values.get("battery_raw", "").splitlines()
        if re.match(
            r"\s*(AC powered|USB powered|Wireless powered|status|health|level|voltage|temperature):",
            line,
        )
    ]
    storage_lines = values.get("storage_raw", "").splitlines()
    storage = storage_lines[-1].split() if len(storage_lines) > 1 else []
    memory = {}
    for line in values.get("memory_raw", "").splitlines():
        key, separator, value = line.partition(":")
        if separator and key in {"MemTotal", "MemAvailable"}:
            memory[key] = value.strip()
    size = next(
        (
            line.split(":", 1)[1].strip()
            for line in values.get("screen_resolution", "").splitlines()
            if ":" in line
        ),
        None,
    )
    return {
        "status": "PARTIAL" if errors else "SUCCESS",
        "serial": selected,
        "manufacturer": values.get("manufacturer"),
        "model": values.get("model"),
        "android_version": values.get("android_version"),
        "sdk_version": values.get("sdk_version"),
        "build_fingerprint": values.get("build_fingerprint"),
        "architecture": values.get("architecture"),
        "screen_resolution": size,
        "battery": battery,
        "storage_data_partition": storage,
        "memory": memory,
        "hardware_features": features,
        "camera_hardware_feature_present": (
            any("hardware.camera" in item for item in features)
            if "features_raw" in values
            else None
        ),
        "microphone_hardware_feature_present": (
            "android.hardware.microphone" in features if "features_raw" in values else None
        ),
        "camera_audio_capture": "NOT_IMPLEMENTED: no Android-side visible test app is included",
        "network_details": "NOT_COLLECTED",
        "errors": errors,
    }


def capture_screenshot(serial: str | None = None) -> dict:
    selected = resolve_device(serial)
    executable = shutil.which("adb")
    if not executable:
        return {"status": "UNAVAILABLE", "error": "ADB was not found on PATH."}
    result = run_binary_process(
        [executable, "-s", selected, "exec-out", "screencap", "-p"],
        timeout=30,
        max_output_bytes=_SCREENSHOT_LIMIT,
    )
    if result.status != "SUCCESS":
        return {
            "status": result.status,
            "error": result.error or result.stderr.decode("utf-8", "replace")[:2000],
        }
    png = result.stdout
    if not png.startswith(b"\x89PNG\r\n\x1a\n"):
        return {"status": "FAILED", "error": "ADB output was not a valid PNG screenshot."}
    serial_dir = re.sub(r"[^A-Za-z0-9._-]", "_", selected)
    directory = data_dir() / "android" / "captures" / serial_dir
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S_%fZ")
    destination = directory / f"screen_{stamp}.png"
    try:
        with destination.open("xb") as capture:
            capture.write(png)
        try:
            os.chmod(destination, 0o600)
        except OSError:
            pass
    except OSError as exc:
        return {"status": "FAILED", "error": f"Could not save screenshot locally: {exc}"}
    return {"status": "SUCCESS", "serial": selected, "path": str(destination), "bytes": len(png)}


def list_captures(serial: str | None = None) -> dict:
    root = data_dir() / "android" / "captures"
    if serial is not None:
        selected = validate_adb_serial(serial)
        capture_root = root / re.sub(r"[^A-Za-z0-9._-]", "_", selected)
    else:
        selected = None
        capture_root = root
    if not capture_root.exists():
        return {"status": "SUCCESS", "serial": selected, "captures": []}
    captures = []
    for path in sorted(capture_root.rglob("*.png"), key=lambda item: item.name, reverse=True):
        try:
            if path.is_symlink() or not path.is_file():
                continue
            captures.append({"path": str(path), "bytes": path.stat().st_size})
        except OSError:
            continue
        if len(captures) >= 500:
            break
    return {"status": "SUCCESS", "serial": selected, "captures": captures}


def list_apps(serial: str | None = None, include_system: bool = False) -> dict:
    selected = resolve_device(serial)
    arguments = ["pm", "list", "packages"]
    if not include_system:
        arguments.append("-3")
    result = _shell(selected, arguments, timeout=30)
    if result["status"] != "SUCCESS":
        return {
            "status": result["status"],
            "serial": selected,
            "error": result.get("stderr") or result.get("error"),
        }
    packages = sorted(
        line.partition(":")[2].strip()
        for line in result["stdout"].splitlines()
        if line.startswith("package:") and line.partition(":")[2].strip()
    )
    return {
        "status": "SUCCESS",
        "serial": selected,
        "scope": "all" if include_system else "third_party",
        "packages": packages,
    }


def app_info(serial: str, package: str) -> dict:
    selected = resolve_device(serial)
    name = validate_android_package(package)
    result = _shell(selected, ["dumpsys", "package", name], timeout=30)
    if result["status"] != "SUCCESS":
        return {
            "status": result["status"],
            "serial": selected,
            "package": name,
            "error": result.get("stderr") or result.get("error"),
        }
    selected_lines = [
        line.strip()
        for line in result["stdout"].splitlines()
        if any(
            field in line
            for field in ("versionCode=", "versionName=", "firstInstallTime=", "lastUpdateTime=")
        )
    ]
    return {
        "status": "SUCCESS",
        "serial": selected,
        "package": name,
        "metadata": selected_lines[:20],
    }


def app_state(serial: str, package: str) -> dict:
    selected = resolve_device(serial)
    name = validate_android_package(package)
    process = _shell(selected, ["pidof", name], timeout=15)
    disabled = _shell(selected, ["pm", "list", "packages", "-d"], timeout=20)
    if disabled["status"] != "SUCCESS":
        return {
            "status": "PARTIAL",
            "serial": selected,
            "package": name,
            "running": None,
            "disabled": None,
            "error": disabled.get("stderr") or disabled.get("error"),
        }
    disabled_packages = {
        line.partition(":")[2].strip()
        for line in disabled["stdout"].splitlines()
        if line.startswith("package:")
    }
    if process["status"] == "SUCCESS":
        running = bool(process["stdout"].strip())
    elif process.get("returncode") == 1:
        running = False
    else:
        running = None
    return {
        "status": "PARTIAL" if running is None else "SUCCESS",
        "serial": selected,
        "package": name,
        "running": running,
        "disabled": name in disabled_packages,
        "process_ids": process.get("stdout", "").strip().split(),
        "state_controls": "enable/disable/suspend/resume are not implemented",
    }


def install_apk(serial: str, path: str, confirmed: bool = False) -> dict:
    selected = resolve_device(serial)
    if not confirmed:
        return {"status": "CANCELLED", "serial": selected, "operation": "install"}
    apk = Path(path).expanduser().resolve(strict=True)
    if not apk.is_file() or apk.suffix.lower() != ".apk":
        raise ValueError("Choose an existing local .apk file.")
    result = _adb(["install", str(apk)], serial=selected, timeout=180)
    return {
        "status": result["status"],
        "serial": selected,
        "path": str(apk),
        "stdout": result.get("stdout"),
        "error": result.get("stderr") or result.get("error"),
    }


def uninstall_app(serial: str, package: str, confirmed: bool = False) -> dict:
    selected = resolve_device(serial)
    name = validate_android_package(package)
    if not confirmed:
        return {
            "status": "CANCELLED",
            "serial": selected,
            "package": name,
            "operation": "uninstall",
        }
    result = _shell(selected, ["pm", "uninstall", name], timeout=60)
    return {
        "status": result["status"],
        "serial": selected,
        "package": name,
        "stdout": result.get("stdout"),
        "error": result.get("stderr") or result.get("error"),
    }


def launch_app(serial: str, package: str) -> dict:
    selected = resolve_device(serial)
    name = validate_android_package(package)
    result = _shell(
        selected, ["monkey", "-p", name, "-c", "android.intent.category.LAUNCHER", "1"], timeout=30
    )
    return {
        "status": result["status"],
        "serial": selected,
        "package": name,
        "stdout": result.get("stdout"),
        "error": result.get("stderr") or result.get("error"),
    }


def stop_app(serial: str, package: str, confirmed: bool = False) -> dict:
    selected = resolve_device(serial)
    name = validate_android_package(package)
    if not confirmed:
        return {
            "status": "CANCELLED",
            "serial": selected,
            "package": name,
            "operation": "force_stop",
        }
    result = _shell(selected, ["am", "force-stop", name], timeout=30)
    return {
        "status": result["status"],
        "serial": selected,
        "package": name,
        "stdout": result.get("stdout"),
        "error": result.get("stderr") or result.get("error"),
    }


def restart_app(serial: str, package: str, confirmed: bool = False) -> dict:
    selected = resolve_device(serial)
    name = validate_android_package(package)
    if not confirmed:
        return {"status": "CANCELLED", "serial": selected, "package": name, "operation": "restart"}
    stopped = stop_app(selected, name, confirmed=True)
    if stopped["status"] != "SUCCESS":
        return {
            "status": stopped["status"],
            "serial": selected,
            "package": name,
            "phase": "force_stop",
            "error": stopped.get("error"),
        }
    launched = launch_app(selected, name)
    return {
        "status": launched["status"],
        "serial": selected,
        "package": name,
        "phase": "launch",
        "stdout": launched.get("stdout"),
        "error": launched.get("error"),
    }


def extract_apks(serial: str, package: str, confirmed: bool = False) -> dict:
    selected = resolve_device(serial)
    name = validate_android_package(package)
    if not confirmed:
        return {
            "status": "CANCELLED",
            "serial": selected,
            "package": name,
            "operation": "extract_apk",
        }
    paths_result = _shell(selected, ["pm", "path", name], timeout=20)
    if paths_result["status"] != "SUCCESS":
        return {
            "status": paths_result["status"],
            "serial": selected,
            "package": name,
            "error": paths_result.get("stderr") or paths_result.get("error"),
        }
    remote_paths = [
        line.partition(":")[2].strip()
        for line in paths_result["stdout"].splitlines()
        if line.startswith("package:")
    ]
    if not remote_paths or any(not _safe_package_path(path) for path in remote_paths):
        return {
            "status": "FAILED",
            "serial": selected,
            "package": name,
            "error": "ADB returned an unsupported or unsafe package path.",
        }
    sizes = []
    for remote in remote_paths:
        size_result = _shell(selected, ["stat", "-c", "%s", remote], timeout=15)
        try:
            size = (
                int(size_result["stdout"].strip())
                if size_result["status"] == "SUCCESS"
                else _EXTRACT_LIMIT + 1
            )
        except ValueError:
            size = _EXTRACT_LIMIT + 1
        sizes.append(size)
    if sum(sizes) > _EXTRACT_LIMIT:
        return {
            "status": "FAILED",
            "serial": selected,
            "package": name,
            "error": "APK extraction is limited to 200 MB; size could not be verified or was too large.",
        }
    directory = data_dir() / "android" / "apps" / re.sub(r"[^A-Za-z0-9._-]", "_", selected) / name
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S_%fZ")
    pulled = []
    for index, remote in enumerate(remote_paths, 1):
        destination = directory / f"{stamp}_{index}.apk"
        result = _adb(["pull", remote, str(destination)], serial=selected, timeout=180)
        if result["status"] != "SUCCESS":
            try:
                destination.unlink(missing_ok=True)
            except OSError:
                pass
            return {
                "status": "PARTIAL" if pulled else result["status"],
                "serial": selected,
                "package": name,
                "files": pulled,
                "error": result.get("stderr") or result.get("error"),
            }
        try:
            os.chmod(destination, 0o600)
        except OSError:
            pass
        pulled.append(str(destination))
    return {
        "status": "SUCCESS",
        "serial": selected,
        "package": name,
        "files": pulled,
        "bytes": sum(sizes),
    }


def device_shell(serial: str, command: str, timeout: float = 60.0) -> dict:
    selected = resolve_device(serial)
    text = command.strip()
    if (
        not text
        or len(text) > 4096
        or any(ord(character) < 32 and character not in "\t" for character in text)
    ):
        raise ValueError(
            "Shell command must be non-empty, at most 4096 characters, and contain no control characters."
        )
    result = _adb(["shell", text], serial=selected, timeout=timeout)
    return {
        "status": result["status"],
        "serial": selected,
        "returncode": result.get("returncode"),
        "stdout": result.get("stdout", ""),
        "stderr": result.get("stderr", ""),
        "error": result.get("error"),
    }


def reboot_device(serial: str, confirmed: bool = False) -> dict:
    selected = resolve_device(serial)
    if not confirmed:
        return {"status": "CANCELLED", "serial": selected, "operation": "reboot"}
    result = _adb(["reboot"], serial=selected, timeout=15)
    return {
        "status": result["status"],
        "serial": selected,
        "stdout": result.get("stdout"),
        "error": result.get("stderr") or result.get("error"),
    }


def mirror_device(serial: str | None = None, max_size: int = 1280, max_fps: int = 30) -> dict:
    selected = resolve_device(serial)
    if isinstance(max_size, bool) or not isinstance(max_size, int) or not 256 <= max_size <= 8192:
        raise ValueError("Mirror max_size must be an integer between 256 and 8192 pixels.")
    if isinstance(max_fps, bool) or not isinstance(max_fps, int) or not 1 <= max_fps <= 120:
        raise ValueError("Mirror max_fps must be an integer from 1 to 120.")
    executable = shutil.which("scrcpy")
    if not executable:
        return {
            "status": "UNAVAILABLE",
            "error": "scrcpy was not found on PATH; install it separately from an official source.",
        }
    argv = [
        executable,
        f"--serial={selected}",
        "--no-audio",
        f"--max-size={max_size}",
        f"--max-fps={max_fps}",
    ]
    try:
        child = subprocess.Popen(argv, shell=False)
    except OSError as exc:
        return {"status": "FAILED", "error": str(exc)}
    try:
        code = child.wait(timeout=3600)
        return {
            "status": "SUCCESS" if code == 0 else "FAILED",
            "serial": selected,
            "returncode": code,
            "session": "closed",
        }
    except subprocess.TimeoutExpired:
        child.terminate()
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
        return {"status": "TIMEOUT", "serial": selected, "session": "terminated after one hour"}
    except KeyboardInterrupt:
        child.terminate()
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
        return {"status": "CANCELLED", "serial": selected, "session": "stopped"}
