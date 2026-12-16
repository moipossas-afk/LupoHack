import json

import pytest

from lupohack.modules.social_auth_lab import (
    audit_synthetic_password_policy,
    read_security_events,
    run_local_simulation,
)


def test_local_simulation_runs_only_bounded_synthetic_scenarios(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))

    report = run_local_simulation()

    assert report["simulation_only"] is True
    assert report["external_network_used"] is False
    assert report["target"] == "ephemeral local HTTP test server at 127.0.0.1"
    assert [item["outcome"] for item in report["attack_visualization"]] == [
        "FAILED",
        "FAILED",
        "SUCCESS",
    ]
    assert report["rate_limit_test"]["detected"] is True
    assert report["rate_limit_test"]["bypass_attempted"] is False
    assert report["lockout_test"]["enforced"] is True
    assert report["failure_monitoring"]["plaintext_passwords_logged"] is False
    assert report["failure_monitoring"]["events_recorded"] == 10

    log_path = tmp_path / "lupohack" / "social-auth-lab" / "events.jsonl"
    raw_log = log_path.read_text(encoding="utf-8")
    assert "Tr@iningOnly-42" not in raw_log
    assert "RateLab-Only!83" not in raw_log
    assert "LockLab-Only!61" not in raw_log
    events = [json.loads(line) for line in raw_log.splitlines()]
    assert all(event["source"] == "127.0.0.1" for event in events)
    assert all("password" not in event for event in events)
    assert all(event["simulated"] is True for event in events)


def test_password_policy_audits_only_synthetic_fixtures_without_returning_values():
    report = audit_synthetic_password_policy()

    assert report["simulation_only"] is True
    assert report["live_breach_corpus_used"] is False
    accounts = {row["synthetic_account"]: row for row in report["accounts"]}
    assert accounts["training-strong"]["status"] == "PASS"
    assert accounts["training-weak"]["status"] == "REVIEW"
    assert all(row["password_value_returned"] is False for row in accounts.values())
    assert all("password" not in row for row in accounts.values())


def test_security_event_review_is_local_and_limit_is_bounded(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    run_local_simulation()

    report = read_security_events(limit=2)

    assert report["simulation_only"] is True
    assert report["event_count"] == 2
    assert all(event["simulated"] for event in report["events"])
    with pytest.raises(ValueError, match="between 1 and 500"):
        read_security_events(limit=501)


def test_menu_has_dedicated_social_authentication_lab_category():
    from lupohack.menu import CATEGORIES

    title, description, actions = CATEGORIES["9"]
    assert title == "SOCIAL AUTHENTICATION LAB"
    assert "Loopback-only" in description
    assert {action for action, _label in actions} == {"1", "2", "3", "4"}


def test_social_lab_cli_has_no_target_or_wordlist_arguments():
    from lupohack.cli import build_parser

    parser = build_parser()
    assert parser.parse_args(["social-lab", "run"]).social_action == "run"
    assert parser.parse_args(["social-lab", "audit"]).social_action == "audit"
    assert parser.parse_args(["social-lab", "events"]).social_action == "events"
    with pytest.raises(SystemExit):
        parser.parse_args(["social-lab", "run", "--target", "example.com"])


def test_menu_executes_policy_audit_and_persists_simulated_report(monkeypatch, tmp_path, capsys):
    from lupohack.cli import menu

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    replies = iter(["9", "2", "Q"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(replies))

    assert menu() == 0

    output = capsys.readouterr().out
    assert "SOCIAL AUTHENTICATION LAB" in output
    assert "synthetic_password_policy_audit" in output
    assert "SIMULATED" in output
    history_dir = tmp_path / "lupohack" / "history"
    assert len(list(history_dir.glob("*.json"))) == 1
    saved = json.loads(next(history_dir.glob("*.json")).read_text(encoding="utf-8"))
    assert saved["module"] == "social_auth_lab"
    assert saved["status"] == "SUCCESS"
