import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from lupohack.cli import _run_android, build_parser
from lupohack.integrations import android

PNG = b"\x89PNG\r\n\x1a\nmock-png"
SERIAL = "R58M123456A"


def _online_device(monkeypatch, serial=SERIAL):
    monkeypatch.setattr(
        android,
        "list_devices",
        lambda: {
            "status": "SUCCESS",
            "devices": [
                {
                    "serial": serial,
                    "state": "ONLINE",
                    "selectable": True,
                    "connection": "USB",
                }
            ],
        },
    )


def test_device_output_parser_preserves_authorization_and_no_permissions_states():
    devices = android.parse_devices(
        "List of devices attached\n"
        "usb-123 device product:demo model:Pixel_8 usb:1-1\n"
        "192.0.2.10:4567 unauthorized\n"
        "bad-port offline\n"
        "usb-locked no permissions (failed to open device)\n"
    )
    assert [device["state"] for device in devices] == [
        "ONLINE",
        "UNAUTHORIZED",
        "OFFLINE",
        "NO_PERMISSIONS",
    ]
    assert devices[0]["connection"] == "USB"
    assert devices[1]["connection"] == "wireless_or_tcpip"


def test_ipv6_adb_serials_are_selectable_and_validated():
    row = android.parse_devices("[2001:db8::10]:5555 device\n")[0]
    assert row["serial"] == "[2001:db8::10]:5555"
    assert row["selectable"] is True
    assert row["connection"] == "wireless_or_tcpip"
    with pytest.raises(ValueError, match="Invalid ADB serial"):
        android.validate_adb_serial("[not-ipv6]:5555")


def test_apk_extraction_accepts_modern_android_paths_but_rejects_traversal():
    assert android._safe_package_path("/data/app/~~random==/org.example.app-random==/base.apk")
    assert not android._safe_package_path("/data/app/../../private/base.apk")


def test_device_selection_requires_explicit_serial_when_ambiguous(monkeypatch):
    monkeypatch.setattr(
        android,
        "list_devices",
        lambda: {
            "status": "SUCCESS",
            "devices": [
                {"serial": "one", "state": "ONLINE", "selectable": True},
                {"serial": "two", "state": "ONLINE", "selectable": True},
            ],
        },
    )
    with pytest.raises(ValueError, match="Multiple authorized devices"):
        android.resolve_device()
    assert android.resolve_device("two") == "two"


def test_empty_device_discovery_reports_disconnected_with_pairing_unknown(monkeypatch):
    monkeypatch.setattr(
        android,
        "_adb",
        lambda *_args, **_kwargs: {
            "status": "SUCCESS",
            "stdout": "List of devices attached\n",
        },
    )
    result = android.list_devices()
    assert result["connection_state"] == "DISCONNECTED"
    assert result["devices"] == []
    assert result["pairing_required"].startswith("UNKNOWN:")


def test_pairing_validates_code_and_redacts_it_from_results(monkeypatch):
    calls = []

    def fake_adb(arguments, **_kwargs):
        calls.append(arguments)
        return {
            "status": "SUCCESS",
            "stdout": "paired using code 123456",
            "stderr": "code 123456 accepted",
            "error": None,
        }

    monkeypatch.setattr(android, "_adb", fake_adb)
    with pytest.raises(ValueError, match="six digits"):
        android.pair_device("192.0.2.10", 37123, "12345")
    result = android.pair_device("192.0.2.10", 37123, "123456")
    assert calls == [["pair", "192.0.2.10:37123", "123456"]]
    assert "123456" not in result["stdout"]
    assert "123456" not in result["error"]
    assert "[REDACTED]" in result["stdout"]


def test_adb_invocation_uses_argv_and_shell_false(monkeypatch):
    monkeypatch.setattr(android.shutil, "which", lambda _name: "/usr/bin/adb")
    calls = []
    monkeypatch.setattr(
        android,
        "_text_result",
        lambda argv, timeout=30: (
            calls.append((argv, timeout))
            or {"status": "SUCCESS", "stdout": "connected", "stderr": "", "error": None}
        ),
    )
    result = android._adb(["connect", "192.0.2.10:5555"])
    assert result["status"] == "SUCCESS"
    assert calls[0][0] == ["/usr/bin/adb", "connect", "192.0.2.10:5555"]
    with pytest.raises(ValueError):
        android.validate_adb_endpoint("192.0.2.10;touch /tmp/x", 5555)


def test_app_metadata_state_and_restart_use_one_package(monkeypatch):
    _online_device(monkeypatch)
    monkeypatch.setattr(
        android,
        "_shell",
        lambda _serial, argv, **_kwargs: {
            "status": "SUCCESS",
            "returncode": 0,
            "stdout": (
                "versionCode=12 minSdk=26 targetSdk=35\nversionName=2.4\n"
                if argv[:2] == ["dumpsys", "package"]
                else "1234\n"
                if argv[0] == "pidof"
                else "package:org.example.disabled\n"
            ),
            "stderr": "",
        },
    )
    info = android.app_info(SERIAL, "org.example.app")
    assert info["status"] == "SUCCESS" and any("versionName" in line for line in info["metadata"])
    state = android.app_state(SERIAL, "org.example.app")
    assert state["running"] is True and state["disabled"] is False
    calls = []
    monkeypatch.setattr(
        android,
        "stop_app",
        lambda serial, package, confirmed=False: (
            calls.append(("stop", serial, package, confirmed)) or {"status": "SUCCESS"}
        ),
    )
    monkeypatch.setattr(
        android,
        "launch_app",
        lambda serial, package: calls.append(("launch", serial, package)) or {"status": "SUCCESS"},
    )
    restarted = android.restart_app(SERIAL, "org.example.app", confirmed=True)
    assert restarted["status"] == "SUCCESS"
    assert calls == [
        ("stop", SERIAL, "org.example.app", True),
        ("launch", SERIAL, "org.example.app"),
    ]
    assert android.restart_app(SERIAL, "org.example.app")["status"] == "CANCELLED"


def test_screenshot_is_saved_privately_and_listed(monkeypatch, tmp_path):
    _online_device(monkeypatch)
    monkeypatch.setattr(android, "data_dir", lambda: tmp_path)
    monkeypatch.setattr(android.shutil, "which", lambda _name: "/usr/bin/adb")
    monkeypatch.setattr(
        android,
        "run_binary_process",
        lambda *_args, **_kwargs: SimpleNamespace(
            status="SUCCESS", stdout=PNG, stderr=b"", error=None
        ),
    )
    result = android.capture_screenshot(SERIAL)
    assert result["status"] == "SUCCESS"
    path = Path(result["path"])
    assert path.read_bytes() == PNG
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o600
    captures = android.list_captures(SERIAL)
    assert captures["captures"][0]["path"] == str(path)


def test_cli_app_restart_does_not_run_before_typed_confirmation(monkeypatch):
    args = build_parser().parse_args(
        ["android", "apps", "restart", "org.example.app", "--serial", SERIAL, "--authorized"]
    )
    monkeypatch.setattr("lupohack.cli.android_lab.resolve_device", lambda _serial: SERIAL)
    prompts = []
    monkeypatch.setattr(
        "lupohack.cli._typed_confirmation",
        lambda message, phrase: prompts.append((message, phrase)) or False,
    )
    monkeypatch.setattr(
        "lupohack.cli.android_lab.restart_app",
        lambda *_args, **_kwargs: pytest.fail("restart ran without confirmation"),
    )
    emitted = []
    monkeypatch.setattr("lupohack.cli._emit", emitted.append)
    monkeypatch.setattr(
        "lupohack.cli._android_record",
        lambda *_args, **_kwargs: pytest.fail("cancelled operation was persisted"),
    )
    _run_android(args)
    assert prompts[0][1] == f"RESTART APP {SERIAL} org.example.app"
    assert emitted == [{"status": "CANCELLED", "serial": SERIAL, "package": "org.example.app"}]


def test_cli_pairing_code_eof_cancels_without_pairing(monkeypatch):
    args = build_parser().parse_args(["android", "pair", "192.0.2.10", "37123", "--authorized"])
    monkeypatch.setattr("lupohack.cli._typed_confirmation", lambda *_args: True)
    monkeypatch.setattr("lupohack.cli.getpass", lambda *_args: (_ for _ in ()).throw(EOFError))
    monkeypatch.setattr(
        "lupohack.cli.android_lab.pair_device",
        lambda *_args: pytest.fail("pairing ran without a pairing code"),
    )
    emitted = []
    monkeypatch.setattr("lupohack.cli._emit", emitted.append)
    _run_android(args)
    assert emitted == [{"status": "CANCELLED", "endpoint": "192.0.2.10:37123"}]


def test_captures_parser_accepts_optional_serial_filter():
    args = build_parser().parse_args(["android", "captures", "--serial", SERIAL])
    assert args.android_action == "captures" and args.serial == SERIAL
