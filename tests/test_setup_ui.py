"""Interactive onboarding, decision summaries and recovery with synthetic identities."""

import json
import secrets

import pytest
import typer
from typer.testing import CliRunner

from narrowkey.cli import app
from narrowkey.local import setup, ui, wizard
from narrowkey.local.broker import Broker
from narrowkey.local.presentation import describe
from narrowkey.local.schema import Error
from narrowkey.local.transport import admin, verifier

WHO = {
    "Account": "123456789012",
    "Arn": "arn:aws:sts::123456789012:assumed-role/Investigator/session",
}
LOGIN = {
    "operation": "login",
    "request": {"profile": "example", "home": "eu-west-1"},
    "pid": 123,
    "nonce": "private-nonce",
    "request_id": "internal-id",
    "catalog": "technical-data",
}


def test_login_and_confirmation_have_distinct_actions():
    start = describe(LOGIN)
    confirm = describe({**LOGIN, "confirm_identity": WHO})
    assert (start.title, start.accept) == ("Sign in to AWS?", "Sign in")
    assert confirm.accept == "Connect"
    assert "example" in start.body
    assert "eu-west-1" in start.body
    assert "Investigator" in confirm.body
    assert WHO["Account"] in confirm.body
    for view in (start, confirm):
        assert "technical-data" not in view.body
        assert "private-nonce" not in view.details
        assert "internal-id" not in view.details
        assert "arn:aws" not in view.body
        assert "{" not in view.body


def test_grant_shows_all_targets_and_escapes_untrusted_claims():
    view = describe(
        {
            "operation": "grant",
            "principal": WHO,
            "blocking": [{"index": 1}],
            "task": {"goal": "Inspect\nApproved\x1b[2J", "destination": "process"},
            "request": {
                "seconds": 60,
                "justification": "check logs",
                "statements": [
                    {
                        "actions": ["s3:GetObject"],
                        "resources": ["arn:aws:s3:::demo/test"],
                        "region": "eu-west-1",
                    },
                    {"actions": ["iam:ListRoles"], "resources": [], "region": "us-east-1"},
                ],
            },
        }
    )
    for text in (
        "arn:aws:s3:::demo/test",
        "eu-west-1",
        "iam:ListRoles",
        "All resources",
        "us-east-1",
        "Needs approval",
        "60 seconds",
    ):
        assert text in view.body
    assert "\x1b" not in view.body
    assert "\nApproved" not in view.body


def test_manual_setup_transcript(monkeypatch):
    seen = []

    def call(op, **args):
        seen.append(op)
        if op == "status":
            return {
                "level": "Development",
                "enrolled": True,
                "owner": True,
                "home": None,
                "principal": None,
                "channel": "terminal",
                "approval_ui": 2,
                "locked": False,
            }
        if op == "login":
            return WHO
        if op == "policy_apply":
            assert json.loads(args["candidate"])["scope_source"] == "task"
        return {}

    monkeypatch.setattr(setup, "interactive", lambda: None)
    monkeypatch.setattr(setup, "rpc", call)
    monkeypatch.setattr(wizard, "profile_choice", lambda: ("demo", "eu-west-1"))
    monkeypatch.setattr(typer, "getchar", lambda: "\r")
    result = CliRunner().invoke(app, ["setup", "--no-agents"], input="\n\n")
    assert result.exit_code == 0, result.exception
    assert seen == ["status", "login", "policy_show", "policy_apply"]
    for label in (
        "Narrowkey setup",
        "AWS account",
        "Investigator",
        "Local protection",
        "Ask me each time",
        "Use an AI reviewer",
        "Configure custom rules",
        "Policy configured",
    ):
        assert label in result.stdout
    assert "arn:aws" not in result.stdout
    assert "{" not in result.stdout


def test_multiselect_keyboard(monkeypatch):
    keys = iter([" ", "\x1b[B", "\x1b[B", " ", "\r"])
    monkeypatch.setattr(typer, "getchar", lambda: next(keys))
    assert ui.choose("Agents", ["Codex", "Claude Code", "Gemini CLI"], multiple=True) == [0, 2]


def test_recovery_screen_restores_terminal_on_abort(monkeypatch, capsys):
    monkeypatch.setattr(ui.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(ui.sys.stdout, "isatty", lambda: True)

    def abort(*args, **kwargs):
        assert kwargs["hide_input"]
        raise typer.Abort()

    monkeypatch.setattr(typer, "prompt", abort)
    monkeypatch.setattr(ui.secrets, "token_urlsafe", lambda n: "fake-code")
    with pytest.raises(typer.Abort):
        ui.recovery_code()
    output = capsys.readouterr().out
    assert output.index("\x1b[?1049h") < output.index("fake-code") < output.index("\x1b[?1049l")


def test_rotation_only_from_paired_owner(tmp_path):
    b = Broker(tmp_path / "db")
    old, new = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    owner = object()
    source = (42, "tty1")
    client = (43, "tty2")
    admin(b, owner, source, "enrol", {"code": old})
    admin(b, owner, source, "pair", {"code": old})
    with pytest.raises(Error):
        b.dispatch("rotate", {"replacement": verifier(new)}, client)
    for allow in [False, True]:
        result = b.dispatch("rotate", {}, client)
        msg = admin(b, owner, source, "next", {})
        answer = {
            "nonce": msg["nonce"],
            "request_id": result["request_id"],
            "allow": allow,
            "replacement": verifier(new),
        }
        with pytest.raises(Error):
            admin(b, object(), client, "answer", answer)
        admin(b, owner, source, "answer", answer)
        assert b.get("verifier") == verifier(new if allow else old)
        assert verifier(new) not in str(b.status(result["request_id"]))
    b.disconnect()
    with pytest.raises(Error, match="pairing_failed"):
        admin(b, owner, source, "pair", {"code": old})
    assert admin(b, owner, source, "pair", {"code": new})["paired"]
    b.db.close()


@pytest.mark.parametrize(("mode", "decision"), [(1, "review"), (2, "allow")])
def test_guided_policy(monkeypatch, mode, decision):
    menus = iter([mode, 0, 2])
    prompts = iter(
        [
            "eu-west-1",
            *(["example/model"] if mode == 1 else []),
            "s3:GetObject",
            "arn:aws:s3:::example-bucket/reports/*",
        ]
    )
    monkeypatch.setattr(ui, "choose", lambda *args: next(menus))
    monkeypatch.setattr(typer, "prompt", lambda *args, **kwargs: next(prompts))
    monkeypatch.setattr(typer, "confirm", lambda *args, **kwargs: False)
    raw = json.loads(wizard.proposal(WHO["Account"], "eu-west-1"))
    policy = wizard.Policy(raw)
    requested = wizard.Statement.parse(raw["permissions"]["scope-1"][0], WHO["Account"])
    assert policy.decide(requested) == decision
    view = describe({"operation": "policy", "principal": WHO, "request": raw})
    assert "arn:aws:s3:::example-bucket/reports/*" in view.body
    assert decision in view.body
    if mode == 1:
        assert "example/model" in view.body


def test_detect_preferred_profile(monkeypatch, tmp_path):
    config = tmp_path / "config"
    config.write_text(
        "[profile work]\nsso_session = test\nregion = eu-west-1\n"
        "[profile demo]\nlogin_session = example\n[profile legacy]\nregion = us-east-1\n"
    )
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "missing"))
    monkeypatch.setenv("AWS_PROFILE", "work")

    def select(title, choices):
        assert choices == ["work", "demo", "Enter another profile"]
        return 0

    monkeypatch.setattr(ui, "choose", select)
    assert wizard.profile_choice() == ("work", "eu-west-1")


def test_restart_notice(monkeypatch, tmp_path):
    monkeypatch.setattr(setup, "interactive", lambda: None)
    monkeypatch.setattr(setup, "STATE", tmp_path)
    (tmp_path / "registered").touch()
    old = {
        "level": "Development",
        "enrolled": True,
        "owner": True,
        "principal": WHO,
        "home": "eu-west-1",
        "channel": "desktop",
        "locked": False,
    }
    policy = {"account": WHO["Account"], "scope_source": "task", "regions": ["eu-west-1"]}
    monkeypatch.setattr(setup, "rpc", lambda op: {"status": old, "policy_show": policy}[op])
    result = CliRunner().invoke(app, ["setup", "--no-agents"])
    assert result.exit_code == 1
    assert "old approval screens" in result.output
    assert "ends active tasks" in result.output
    assert "launchctl kickstart" in result.output or "systemctl --user restart" in result.output
