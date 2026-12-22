"""One-terminal setup with a real in-process broker, synthetic identities and fake keys."""

import hashlib
import json
import re
import sys
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from narrowkey.cli import app
from narrowkey.local import BUILD, custody, integrations, provider, setup, transport, ui, wizard
from narrowkey.local.broker import Broker
from narrowkey.local.presentation import describe
from narrowkey.local.schema import Error
from narrowkey.local.transport import admin

WHO = {
    "Account": "123456789012",
    "Arn": "arn:aws:sts::123456789012:assumed-role/Investigator/session",
    "UserId": "AROAEXAMPLE:session",
}
TERMINAL = (42, "ttys001")
AGENT = (43, "??")
ENTER, DOWN, SPACE = "\r", "\x1b[B", " "
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


LOGINS: list[dict] = []


@pytest.fixture
def broker(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    b = Broker(state / "journal.sqlite")
    logins = LOGINS
    logins.clear()

    def call(**payload):
        logins.append(payload)
        if payload.get("op") == "login" and not payload.get("browser") and b.get("expired"):
            raise Error("login_required")
        return WHO

    def owner(op, **data):
        result = admin(b, object(), TERMINAL, op, data)
        if "error" in result:
            raise Error(result["error"])
        return result

    monkeypatch.setattr(provider, "call", call)
    monkeypatch.setattr(setup, "interactive", lambda: None)
    monkeypatch.setattr(setup, "rpc", lambda op, **kw: b.dispatch(op, kw, AGENT))
    monkeypatch.setattr(integrations, "rpc", lambda op, **kw: b.dispatch(op, kw, AGENT))
    monkeypatch.setattr(setup, "owner", owner)
    monkeypatch.setattr(setup, "ensure_service", lambda: (b.dispatch("status", {}, AGENT), True))
    monkeypatch.setattr(integrations, "check", lambda: [])
    monkeypatch.setattr(integrations, "installed", lambda name: False)
    for module in (integrations, custody, setup, transport):
        monkeypatch.setattr(module, "STATE", state)
    monkeypatch.setattr(
        wizard,
        "profiles",
        lambda: {"narrowkey": {"login_session": "x"}, "work": {"sso_session": "y"}},
    )
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    yield b
    b.db.close()


def keys(monkeypatch, *presses):
    feed = iter(presses)
    monkeypatch.setattr(typer, "getchar", lambda: next(feed))


def run(*args, input=""):
    result = CliRunner().invoke(app, ["setup", *args], input=input)
    return result, ANSI.sub("", result.output)


def test_first_run_transcript(broker, monkeypatch, tmp_path):
    (tmp_path / "home/.codex").mkdir(parents=True)
    (tmp_path / "home/.codex/config.toml").write_text('model = "x"\n')
    monkeypatch.setattr(integrations, "installed", lambda name: name == "codex")
    keys(
        monkeypatch,
        ENTER,  # profile narrowkey
        ENTER,  # ask me each time
        *[DOWN] * 5,  # agents: Codex is preselected, also select T3 Code
        SPACE,
        ENTER,
    )
    result, out = run(input="\n")
    assert result.exit_code == 0, out
    expected = [
        "Narrowkey setup",
        "AWS profile",
        "✓ narrowkey",
        "AWS account       123456789012",
        "Role              Investigator",
        "Regions           Any",
        "Local protection  Development",
        "Apps running as you can still use this profile directly.",
        "How should Narrowkey decide requests?",
        "✓ Ask me each time",
        "Agent integrations",
        "✓ Codex, T3 Code",
        "~/.codex/config.toml, ~/.agents/skills/narrowkey/SKILL.md",
        "Apply? [Y/n]",
        "✓ Narrowkey starts when you sign in",
        "✓ Codex connected",
        "! Add this MCP server in T3 Code settings:",
        "      ",
        "mcp --client t3-code",
        "Setup complete",
        "You approve in the conversation.",
    ]
    position = 0
    for text in expected:
        position = out.index(text, position)
    assert "Opening the browser" not in out
    for leak in ("arn:aws", "{", "Traceback", "recovery", "approve in a separate"):
        assert leak not in out
    assert broker.trusted() == {"codex", "t3-code"}
    assert broker.policy.manual
    assert broker.policy.home == "us-east-1"
    config = (tmp_path / "home/.codex/config.toml").read_text()
    assert '"--client", "codex"' in config
    assert 'model = "x"' in config


def test_expired_session_opens_browser_once(broker, monkeypatch):
    broker.put("expired", True)
    keys(monkeypatch, ENTER, ENTER)
    result, out = run("--no-agents")
    assert result.exit_code == 0, out
    assert out.count("Opening the browser to sign in to narrowkey…") == 1
    assert "✓ Signed in" in out
    assert [p.get("browser", False) for p in LOGINS] == [False, True]


def test_rerun_keeps_everything(broker, monkeypatch):
    keys(monkeypatch, ENTER, ENTER)
    assert run("--no-agents")[0].exit_code == 0
    policy = broker.policy
    integrations.install("codex", integrations.plan("codex"))
    broker.put("clients", ["codex"])
    broker.invalidate(True)  # a restart signs the broker out
    keys(monkeypatch, ENTER)
    result, out = run()
    assert result.exit_code == 0, out
    for text in (
        "AWS account       123456789012",
        "Decisions         Ask me each time",
        "Agents            Codex",
        "What do you want to change?",
        "✓ Nothing",
        "Setup complete",
    ):
        assert text in out
    for absent in ("✓ narrowkey", "How should", "Opening the browser", "Restart Narrowkey"):
        assert absent not in out
    assert broker.policy is policy
    assert broker.login
    assert broker.login["principal"] == WHO


def test_upgrade_asks_before_restart(broker, monkeypatch):
    keys(monkeypatch, ENTER, ENTER)
    assert run("--no-agents")[0].exit_code == 0
    stale = {**broker.dispatch("status", {}, AGENT), "build": "old"}
    restarted = []
    monkeypatch.setattr(setup, "ensure_service", lambda: (stale, False))

    def restart():
        restarted.append(True)
        return broker.dispatch("status", {}, AGENT)

    monkeypatch.setattr(setup, "restart", restart)
    keys(monkeypatch, ENTER)
    result, out = run(input="\n")
    assert result.exit_code == 0, out
    assert restarted
    summary = out.index("AWS account")
    question = out.index("Restart Narrowkey to use the new version? Active tasks end. [Y/n]")
    assert summary < question < out.index("✓ Narrowkey restarted") < out.index("What do you want")

    restarted.clear()
    result, out = run(input="n\n")
    assert result.exit_code == 1
    assert not restarted
    assert "Setup needs the new version." in out
    assert "Traceback" not in out


@pytest.mark.parametrize(
    ("failure", "message"),
    [
        (OSError(61, "Connection refused"), "Could not reach Narrowkey."),
        (Error("service_start_failed"), "Could not start the Narrowkey service."),
        (RuntimeError("boom"), "Something went wrong (RuntimeError)."),
    ],
)
def test_failures_are_one_sentence(broker, monkeypatch, failure, message):
    def fail():
        raise failure

    monkeypatch.setattr(setup, "ensure_service", fail)
    result, out = run()
    assert result.exit_code == 1
    assert message in out
    assert "Traceback" not in out


def test_ctrl_c_cancels_cleanly(broker, monkeypatch):
    keys(monkeypatch, "\x03")
    result, out = run()
    assert result.exit_code == 130
    assert "Cancelled." in out


def test_profile_choice_offers_new_sign_in(monkeypatch, tmp_path):
    config = tmp_path / "config"
    config.write_text(
        "[profile work]\nsso_session = test\nregion = eu-west-1\n"
        "[profile demo]\nlogin_session = example\n[profile legacy]\nregion = us-east-1\n"
    )
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "missing"))
    monkeypatch.setenv("AWS_PROFILE", "work")

    def select(title, choices):
        assert choices == ["work", "demo", "Sign in to another account"]
        return 0

    monkeypatch.setattr(ui, "choose", select)
    assert wizard.profile_choice() == ("work", "eu-west-1")


def test_owner_socket_needs_a_terminal(broker):
    with pytest.raises(Error, match="terminal_required"):
        admin(broker, object(), AGENT, "sign_in", {"profile": "narrowkey", "home": "us-east-1"})
    with pytest.raises(Error, match="login_in_terminal"):
        broker.dispatch("login", {}, AGENT)
    assert broker.login is None


def test_restart_signs_in_with_saved_profile(broker):
    admin(broker, object(), TERMINAL, "sign_in", {"profile": "narrowkey", "home": "us-east-1"})
    broker.login = None
    with pytest.raises(Error, match="no_policy"):
        broker.dispatch("list_grants", {"task_id": "x"}, AGENT)
    assert broker.dispatch("status", {}, AGENT)["principal"] == WHO
    assert not LOGINS[-1].get("browser")
    broker.login = None
    broker.put("expired", True)
    for _ in range(2):
        with pytest.raises(Error, match="login_required"):
            broker.dispatch("list_grants", {"task_id": "x"}, AGENT)
    assert len(LOGINS) == 3  # no repeated AWS calls within 30 seconds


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
        "all resources",
        "us-east-1",
        "Needs approval",
        "60 seconds",
    ):
        assert text in view.body
    assert "\x1b" not in view.body
    assert "\nApproved" not in view.body


def test_multiselect_keyboard(monkeypatch):
    keys(monkeypatch, SPACE, DOWN, DOWN, SPACE, ENTER)
    assert ui.choose("Agents", ["Codex", "Claude Code", "Gemini CLI"], multiple=True) == [0, 2]


def test_managed_entry_is_updated_and_foreign_entry_kept(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(integrations, "STATE", tmp_path / "state")
    settings = tmp_path / ".claude.json"
    settings.write_text(json.dumps({"mcpServers": {"narrowkey": {"command": "custom"}}}))
    assert settings not in integrations.plan("claude-code")
    integrations.install("claude-code", integrations.plan("claude-code"))
    assert json.loads(settings.read_text())["mcpServers"]["narrowkey"] == {"command": "custom"}
    settings.write_text("{}")
    integrations.install("claude-code", integrations.plan("claude-code"))
    entry = json.loads(settings.read_text())["mcpServers"]["narrowkey"]
    assert entry["args"][-2:] == ["--client", "claude-code"]
    assert entry["command"] == sys.executable
    assert integrations.plan("claude-code") == {}
    integrations.remove()
    assert json.loads(settings.read_text()) == {"mcpServers": {}}


def test_codex_block_replaced_in_place(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(integrations, "STATE", tmp_path / "state")
    config = tmp_path / ".codex/config.toml"
    config.parent.mkdir()
    config.write_text('model = "x"\n\n[mcp_servers.other]\ncommand = "y"\n')
    integrations.install("codex", integrations.plan("codex"))
    changes = integrations.plan("codex")
    assert config not in changes
    text = config.read_text()
    assert text.count("[mcp_servers.narrowkey]") == 1
    assert "[mcp_servers.other]" in text
    integrations.remove()
    assert config.read_text() == 'model = "x"\n\n[mcp_servers.other]\ncommand = "y"\n'


def test_build_is_stable():
    from narrowkey.local import _build

    assert _build() == BUILD


def test_task_form_matches_transcript():
    view = describe(
        {
            "operation": "task",
            "principal": WHO,
            "pid": 15745,
            "client_name": "codex",
            "task": {
                "goal": "Investigate missing records in batch 42",
                "deadline": "2026-12-21T14:30:00+00:00",
                "destination": "process",
                "scope": {
                    "statements": [
                        {
                            "actions": ["s3:GetObject"],
                            "resources": ["arn:aws:s3:::reports/2026-12-20/*"],
                            "region": "eu-west-1",
                        }
                    ]
                },
            },
        },
        inline=True,
    )
    assert (view.title, view.accept) == ("New task", "Approve")
    assert view.body == (
        "Investigate missing records in batch 42\n\n"
        "Account    123456789012 / Investigator\n"
        "Access     s3:GetObject, arn:aws:s3:::reports/2026-12-20/*, eu-west-1\n"
        "Until      21 Dec 14:30 UTC"
    )


def test_status_in_terminal(broker, monkeypatch):
    keys(monkeypatch, ENTER, ENTER)
    assert run("--no-agents")[0].exit_code == 0
    from narrowkey import cli

    monkeypatch.setattr(cli, "rpc", lambda op, **kw: broker.dispatch(op, kw, AGENT))
    monkeypatch.setattr(cli, "terminal", lambda: True)
    out = ANSI.sub("", CliRunner().invoke(app, ["status"]).output)
    for text in ("AWS account       123456789012", "Signed in         Yes", "Terminal"):
        assert text in out
    assert "{" not in out


def test_confirm_accepts_russian_layout_and_warns_in_place(monkeypatch, capsys):
    answers = iter(["\u041d", "maybe", "\u0442"])  # Cyrillic y and n keys on a Russian layout
    monkeypatch.setattr(typer, "prompt", lambda *args, **kwargs: next(answers))
    assert ui.confirm("Apply?", default=False) is True
    capsys.readouterr()
    assert ui.confirm("Apply?", default=True) is False
    assert ANSI.sub("", capsys.readouterr().out) == "  ! Type y or n.\n"


OPENCODE = """{
  // keep this comment
  "$schema": "https://opencode.ai/config.json",
  "provider": {"openrouter": {"type": "api"}},
}
"""


def test_opencode_jsonc_keeps_comments(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(integrations, "STATE", tmp_path / "state")
    settings = tmp_path / ".config/opencode/opencode.json"
    settings.parent.mkdir(parents=True)
    settings.write_text(OPENCODE)
    integrations.install("opencode", integrations.plan("opencode"))
    text = settings.read_text()
    assert "// keep this comment" in text
    parsed = json.loads(integrations.plain(text))
    assert parsed["mcp"]["narrowkey"]["command"][-2:] == ["--client", "opencode"]
    assert integrations.plan("opencode") == {}
    assert integrations.remove() == []
    assert settings.read_text() == OPENCODE


def test_opencode_with_mcp_section_is_skipped_with_reason(broker, monkeypatch, tmp_path):
    settings = tmp_path / "home/.config/opencode/opencode.json"
    settings.parent.mkdir(parents=True)
    settings.write_text('{\n  // mine\n  "mcp": {"other": {}},\n}\n')
    monkeypatch.setattr(integrations, "installed", lambda name: name == "opencode")
    keys(monkeypatch, ENTER, ENTER, ENTER)
    result, out = run()
    assert result.exit_code == 0, out
    assert "! Skipped OpenCode: ~/.config/opencode/opencode.json already has an mcp section." in out
    assert "opencode" not in broker.trusted()


def test_uninstall_removes_entry_after_other_edits(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(integrations, "STATE", tmp_path / "state")
    settings = tmp_path / ".claude.json"
    integrations.install("claude-code", integrations.plan("claude-code"))
    data = json.loads(settings.read_text())
    data["numStartups"] = 7  # Claude Code rewrites this file all the time
    settings.write_text(json.dumps(data))
    assert integrations.remove() == []
    assert json.loads(settings.read_text()) == {"mcpServers": {}, "numStartups": 7}


def test_uninstall_undoes_setup_and_keeps_audit_and_policy(broker, monkeypatch, tmp_path):
    home, token = aws_home(tmp_path)
    monkeypatch.delenv("AWS_CONFIG_FILE", raising=False)
    monkeypatch.delenv("AWS_LOGIN_CACHE_DIRECTORY", raising=False)
    keys(monkeypatch, ENTER, ENTER)
    result, out = run("--agents", "codex", input="y\ny\n")
    assert result.exit_code == 0, out
    broker.set_clients(["codex", "t3-code"])
    setup.skipped(["gemini"])
    policy = broker.get("policy")
    events = broker.db.execute("SELECT * FROM events").fetchall()
    config, skill = integrations.paths("codex")
    assert skill.is_file()
    assert custody.moved()

    result = CliRunner().invoke(app, ["uninstall"], input="\n")
    assert result.exit_code == 1
    assert "skills" in result.output
    assert skill.is_file()
    assert custody.moved()
    assert not broker.shutdown_after
    assert broker.trusted() == {"codex", "t3-code"}

    result = CliRunner().invoke(app, ["uninstall"], input="y\n")
    assert result.exit_code == 0, result.output
    assert "T3 Code" in result.output
    assert "by hand" in result.output
    assert "narrowkey" not in config.read_text()
    assert not skill.parent.exists()
    assert not integrations.managed()
    assert not custody.moved()
    assert (home / ".aws/login/cache" / token).is_file()
    assert "[profile narrowkey]" in (home / ".aws/config").read_text()
    assert broker.shutdown_after
    assert not broker.get("login")
    assert not broker.trusted()
    assert not setup.skipped()
    assert policy
    assert broker.get("policy") == policy
    assert events
    assert broker.db.execute("SELECT * FROM events").fetchall() == events


def test_uninstall_offline_keeps_custom_skills_and_can_repeat(broker, monkeypatch):
    def offline(op):
        raise ConnectionRefusedError

    monkeypatch.setattr(setup, "owner", offline)
    setup.kept("work")
    broker.set_clients(["gemini"])
    broker.put("login", {"profile": "work"})
    _, custom = integrations.paths("gemini")
    custom.parent.mkdir(parents=True)
    custom.write_text("pre-existing")
    for name in ("gemini", "claude-code", "opencode", "claude-code:~/.claude-personal"):
        integrations.install(name, integrations.plan(name))
    _, edited = integrations.paths("claude-code")
    edited.write_text("mine")
    _, linked = integrations.paths("opencode")
    linked.unlink()
    linked.symlink_to(integrations.SKILL)
    _, managed = integrations.paths("claude-code:~/.claude-personal")
    sibling = managed.with_name("notes.md")
    sibling.write_text("keep")

    for i in range(2):
        result = CliRunner().invoke(app, ["uninstall"], input="yes\n")
        assert result.exit_code == 0, result.output
        if not i:
            assert integrations.short(edited) in result.output
            assert integrations.short(linked) in result.output
        assert not managed.exists()
        assert sibling.read_text() == "keep"
        assert edited.read_text() == "mine"
        assert linked.is_symlink()
        assert custom.read_text() == "pre-existing"
        assert not broker.get("login")
        assert not broker.trusted()
        assert not setup.kept()


def test_uninstall_leaves_incompatible_journal_intact(broker):
    broker.put("schema", 2)
    broker.set_clients(["codex"])
    result = CliRunner().invoke(app, ["uninstall"], input="yes\n")
    assert result.exit_code == 1
    assert "cannot read the saved settings" in result.output
    assert broker.trusted() == {"codex"}


def test_shared_codex_skill_lasts_until_final_disconnect(broker):
    first, second = "codex", "codex:~/.codex-work"
    plans = {n: integrations.plan(n) for n in (first, second)}
    for name, changes in plans.items():
        integrations.install(name, changes)
    _, skill = integrations.paths(first)
    assert integrations.remove([first]) == []
    assert skill.is_file()
    assert integrations.managed() == [second]
    result = CliRunner().invoke(app, ["uninstall"], input="yes\n")
    assert result.exit_code == 0, result.output
    assert not skill.parent.exists()
    assert not integrations.managed()


def test_claude_desktop_is_configured_automatically(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(integrations, "STATE", tmp_path / "state")
    changes = integrations.plan("claude-desktop")
    (path,) = changes
    assert path.name == "claude_desktop_config.json"
    integrations.install("claude-desktop", changes)
    entry = json.loads(path.read_text())["mcpServers"]["narrowkey"]
    assert entry["args"][-2:] == ["--client", "claude-desktop"]


def test_old_manifest_still_uninstalls(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(integrations, "STATE", tmp_path / "state")
    integrations.install("gemini", integrations.plan("gemini"))
    skill = tmp_path / ".gemini/skills/narrowkey/SKILL.md"
    record = tmp_path / "state/managed-gemini.json"
    digest = json.loads(record.read_text())["files"]["~/.gemini/skills/narrowkey/SKILL.md"]
    record.write_text(
        json.dumps({".gemini/settings.json": "x", str(skill.relative_to(tmp_path)): digest})
    )
    assert integrations.remove() == []
    assert json.loads((tmp_path / ".gemini/settings.json").read_text()) == {"mcpServers": {}}
    assert not skill.exists()


def test_clearing_an_agent_disconnects_it(broker, monkeypatch, tmp_path):
    monkeypatch.setattr(integrations, "installed", lambda name: name in ("codex", "gemini"))
    keys(monkeypatch, ENTER, ENTER, ENTER)
    assert run(input="\n")[0].exit_code == 0
    assert broker.trusted() == {"codex", "gemini"}
    keys(monkeypatch, *[DOWN] * 3, ENTER, SPACE, ENTER)  # Agents, then clear Codex
    result, out = run()
    assert result.exit_code == 0, out
    assert "Agents            Codex, Gemini CLI" in out
    assert "✓ Codex disconnected\n\nSetup complete" in out
    assert broker.trusted() == {"gemini"}
    assert "narrowkey" not in (tmp_path / "home/.codex/config.toml").read_text()


def test_other_claude_config_folder_is_listed_and_configured(broker, monkeypatch, tmp_path):
    home = tmp_path / "home"
    personal = home / ".claude-personal"
    personal.mkdir(parents=True)
    (personal / ".claude.json").write_text("{}")
    linked = home / ".codex-t3/personal"
    linked.mkdir(parents=True)
    (home / ".codex").mkdir()
    (home / ".codex/config.toml").write_text("")
    (linked / "config.toml").symlink_to(home / ".codex/config.toml")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(personal))
    assert integrations.instances() == [
        "codex",
        "claude-code",
        "claude-code:~/.claude-personal",
        "gemini",
        "opencode",
        "claude-desktop",
        "t3-code",
    ]
    monkeypatch.setattr(
        integrations, "installed", lambda name: name == "claude-code:~/.claude-personal"
    )
    keys(monkeypatch, ENTER, ENTER, ENTER)
    result, out = run(input="\n")
    assert result.exit_code == 0, out
    assert "✓ Claude Code (~/.claude-personal)" in out
    assert "~/.claude-personal/.claude.json, ~/.claude-personal/skills/narrowkey/SKILL.md" in out
    entry = json.loads((personal / ".claude.json").read_text())["mcpServers"]["narrowkey"]
    assert entry["args"][-2:] == ["--client", "claude-code"]
    assert (personal / "skills/narrowkey/SKILL.md").is_file()
    assert not (home / ".claude.json").exists()
    assert broker.trusted() == {"claude-code"}
    assert integrations.remove() == []
    assert json.loads((personal / ".claude.json").read_text()) == {"mcpServers": {}}


AWS_CONFIG = """[default]
region = eu-west-1

[profile narrowkey]
login_session = arn:aws:sts::123456789012:assumed-role/Investigator/session

[profile work]
sso_session = corp
sso_account_id = 123456789012

[profile other]
sso_session = corp

[sso-session corp]
sso_start_url = https://example.awsapps.com/start
"""


def aws_home(tmp_path):
    home = tmp_path / "home"
    (home / ".aws/login/cache").mkdir(parents=True)
    (home / ".aws/config").write_text(AWS_CONFIG)
    session = "arn:aws:sts::123456789012:assumed-role/Investigator/session"
    token = hashlib.sha256(session.encode()).hexdigest() + ".json"
    (home / ".aws/login/cache" / token).write_text('{"token": "fake"}')
    return home, token


def test_move_and_restore_profile(monkeypatch, tmp_path):
    home, token = aws_home(tmp_path)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("AWS_CONFIG_FILE", raising=False)
    monkeypatch.delenv("AWS_LOGIN_CACHE_DIRECTORY", raising=False)
    monkeypatch.setattr(custody, "STATE", tmp_path / "state")
    assert custody.movable("narrowkey")
    assert not custody.movable("missing")
    assert custody.shared_session("work") == ["other"]
    custody.move("narrowkey")
    config = (home / ".aws/config").read_text()
    assert "narrowkey" not in config
    assert "[profile work]" in config
    assert "[default]" in config
    assert not (home / ".aws/login/cache" / token).exists()
    env = custody.environment()
    assert "[profile narrowkey]" in Path(env["AWS_CONFIG_FILE"]).read_text()
    assert (Path(env["AWS_LOGIN_CACHE_DIRECTORY"]) / token).read_text() == '{"token": "fake"}'
    assert oct(custody.private().stat().st_mode & 0o777) == "0o700"
    assert custody.restore() == "narrowkey"
    assert "[profile narrowkey]" in (home / ".aws/config").read_text()
    assert (home / ".aws/login/cache" / token).is_file()
    assert not custody.private().exists()
    assert custody.restore() is None


def test_setup_moves_profile_and_signs_in_privately(broker, monkeypatch, tmp_path):
    home, _ = aws_home(tmp_path)
    monkeypatch.delenv("AWS_CONFIG_FILE", raising=False)
    monkeypatch.delenv("AWS_LOGIN_CACHE_DIRECTORY", raising=False)
    keys(monkeypatch, ENTER, ENTER)
    result, out = run("--no-agents", input="\n")
    assert result.exit_code == 0, out
    assert "Agents can use the narrowkey profile directly and skip Narrowkey." in out
    assert "Move it into Narrowkey? The AWS CLI will no longer see it. [Y/n]" in out
    assert "✓ Moved narrowkey out of ~/.aws/config" in out
    assert "Apps running as you can still use this profile directly." not in out
    assert "narrowkey" not in (home / ".aws/config").read_text()
    assert broker.dispatch("status", {}, AGENT)["private"] is True
    assert LOGINS[-1]["private"] is True
    broker.invalidate(True)
    keys(monkeypatch, ENTER)
    result, out = run()
    assert result.exit_code == 0, out
    assert "Move it into Narrowkey" not in out
    assert LOGINS[-1]["private"] is True


def test_declined_move_is_not_asked_again(broker, monkeypatch, tmp_path):
    home, _ = aws_home(tmp_path)
    monkeypatch.delenv("AWS_CONFIG_FILE", raising=False)
    monkeypatch.delenv("AWS_LOGIN_CACHE_DIRECTORY", raising=False)
    keys(monkeypatch, ENTER, ENTER)
    result, out = run("--no-agents", input="n\n")
    assert result.exit_code == 0, out
    assert "Agents can use the narrowkey profile directly and skip Narrowkey." in out
    assert "Move it into Narrowkey? The AWS CLI will no longer see it. [Y/n] n" in out
    assert "[profile narrowkey]" in (home / ".aws/config").read_text()
    keys(monkeypatch, ENTER)
    result, out = run()
    assert result.exit_code == 0, out
    assert "Move it into Narrowkey" not in out


def test_form_puts_task_and_access_in_the_first_two_lines():
    from narrowkey.local import inline

    statement = {"actions": ["s3:ListAllMyBuckets"], "region": "ap-south-1", "resources": []}
    msg = {
        "operation": "task",
        "principal": WHO,
        "task": {
            "goal": "Count the S3 buckets",
            "deadline": "2026-12-21T14:30:00+00:00",
            "destination": "process",
            "scope": {"statements": [statement]},
        },
    }
    text, _, label = inline.form(msg)
    assert text.splitlines()[:2] == [
        "Narrowkey new task: Count the S3 buckets",
        "s3:ListAllMyBuckets, all resources, ap-south-1",
    ]
    assert "Account    123456789012 / Investigator" in text
    assert label == "Approve"


def test_rerun_offers_a_new_agent_config_once(broker, monkeypatch, tmp_path):
    keys(monkeypatch, ENTER, ENTER)
    assert run("--no-agents")[0].exit_code == 0
    integrations.install("codex", integrations.plan("codex"))
    broker.put("clients", ["codex"])
    personal = tmp_path / "home/.claude-personal"
    personal.mkdir(parents=True)
    (personal / ".claude.json").write_text("{}")
    monkeypatch.setattr(
        integrations, "installed", lambda n: n in ("codex", "claude-code:~/.claude-personal")
    )
    keys(monkeypatch, ENTER)  # accept the picker with the new config preselected
    result, out = run(input="\n")
    assert result.exit_code == 0, out
    assert "Agents            Codex" in out
    assert "Not connected yet: Claude Code (~/.claude-personal)" in out
    assert "✓ Codex, Claude Code (~/.claude-personal)" in out
    assert "✓ Claude Code (~/.claude-personal) connected" in out
    assert "  Claude Code (~/.claude-personal)  ~/.claude-personal/.claude.json" in out
    assert "What do you want to change?" not in out
    assert "narrowkey" in (personal / ".claude.json").read_text()
    keys(monkeypatch, ENTER)
    result, out = run()
    assert "Agents            Codex, Claude Code (~/.claude-personal)" in out
    assert "Not connected yet" not in out


def test_cleared_new_config_is_not_offered_again(broker, monkeypatch, tmp_path):
    keys(monkeypatch, ENTER, ENTER)
    assert run("--no-agents")[0].exit_code == 0
    personal = tmp_path / "home/.claude-personal"
    personal.mkdir(parents=True)
    (personal / ".claude.json").write_text("{}")
    monkeypatch.setattr(integrations, "installed", lambda n: n == "claude-code:~/.claude-personal")
    keys(monkeypatch, DOWN, DOWN, SPACE, ENTER)  # clear it in the picker
    assert run()[0].exit_code == 0
    keys(monkeypatch, ENTER)
    result, out = run()
    assert result.exit_code == 0, out
    assert "Not connected yet" not in out
    assert "What do you want to change?" in out


def test_rerun_with_a_deleted_profile_offers_the_picker(broker, monkeypatch):
    keys(monkeypatch, ENTER, ENTER)
    assert run("--no-agents")[0].exit_code == 0
    broker.invalidate(True)
    original = provider.call

    def call(**payload):
        if payload.get("profile") == "narrowkey":
            LOGINS.append(payload)
            raise Error("profile_not_found")
        return original(**payload)

    monkeypatch.setattr(provider, "call", call)
    keys(monkeypatch, DOWN, ENTER)  # choose "work"
    result, out = run()
    assert result.exit_code == 0, out
    assert "! The narrowkey profile is no longer in ~/.aws/config." in out
    assert "✓ work" in out
    assert "Setup complete" in out
    assert "Traceback" not in out
    assert broker.dispatch("status", {}, AGENT)["profile"] == "work"


def test_deleted_profile_path_still_offers_new_agents(broker, monkeypatch, tmp_path):
    keys(monkeypatch, ENTER, ENTER)
    assert run("--no-agents")[0].exit_code == 0
    broker.invalidate(True)
    personal = tmp_path / "home/.claude-personal"
    personal.mkdir(parents=True)
    (personal / ".claude.json").write_text("{}")
    monkeypatch.setattr(integrations, "installed", lambda n: n == "claude-code:~/.claude-personal")
    original = provider.call

    def call(**payload):
        if payload.get("profile") == "narrowkey":
            raise Error("profile_not_found")
        return original(**payload)

    monkeypatch.setattr(provider, "call", call)
    keys(monkeypatch, DOWN, ENTER, ENTER)  # choose "work", accept the agent picker
    result, out = run(input="\n")
    assert result.exit_code == 0, out
    assert "Not connected yet: Claude Code (~/.claude-personal)" in out
    assert "✓ Claude Code (~/.claude-personal) connected" in out


FAKE_AWS = """#!/bin/sh
# Stand-in for aws login: print what the real CLI prints and write the profile.
echo "Attempting to open the login page for us-east-1 in your default browser."
echo "If the browser does not open, open the following URL:"
echo ""
echo "https://signin.aws.amazon.com/v1/authorize?code=fake"
case "$*" in *"--region us-east-1"*) ;; *) echo "region missing" >&2; exit 2;; esac
ERROR="aws: [ERROR]: An error occurred (AccessDenied) when logging in"
[ -n "$FAIL" ] && { echo "$ERROR"; exit 255; }
SESSION="arn:aws:sts::1:assumed-role/R/s"
printf '[profile %s]\\nlogin_session = %s\\n' "$3" "$SESSION" >> "$AWS_CONFIG_FILE"
echo ""
echo "Updated profile $3 to use arn credentials."
"""


@pytest.mark.parametrize("fail", [False, True])
def test_new_profile_keeps_aws_login_output_in_layout(monkeypatch, tmp_path, capsys, fail):
    fake = tmp_path / "aws"
    fake.write_text(FAKE_AWS)
    fake.chmod(0o755)
    config = tmp_path / "config"
    config.write_text("")
    monkeypatch.setenv("NARROWKEY_AWS_CLI", str(fake))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    if fail:
        monkeypatch.setenv("FAIL", "1")
    monkeypatch.setattr(typer, "prompt", lambda *args, **kwargs: "narrowkey")
    if fail:
        with pytest.raises(Error, match="login_failed"):
            wizard.new_profile()
    else:
        assert wizard.new_profile() == ("narrowkey", None)
    captured = capsys.readouterr()
    out = ANSI.sub("", captured.out + captured.err)
    assert "  Opening the browser to sign in…" in out
    assert "      https://signin.aws.amazon.com/v1/authorize?code=fake" in out
    for noise in ("Attempting to open", "Updated profile", "region missing"):
        assert noise not in out
    for line in out.splitlines()[2:]:  # after the "AWS profile" heading
        assert not line or line.startswith("  "), line
    if fail:
        assert "  ✗ aws: [ERROR]: An error occurred (AccessDenied) when logging in" in out
    else:
        assert "  ✓ Signed in" in out


def test_stale_default_profile_does_not_break_region_lookup(monkeypatch):
    from narrowkey.local import iam

    iam.regions.cache_clear()
    monkeypatch.setenv("AWS_DEFAULT_PROFILE", "deleted")
    monkeypatch.setenv("AWS_PROFILE", "deleted")
    try:
        assert iam.regions()["ap-south-1"] == "aws"
    finally:
        iam.regions.cache_clear()


def test_doctor_in_terminal(broker, monkeypatch, tmp_path):
    keys(monkeypatch, ENTER, ENTER)
    assert run("--no-agents")[0].exit_code == 0
    from narrowkey import cli

    (tmp_path / "home/.aws").mkdir(parents=True, exist_ok=True)
    (tmp_path / "home/.aws/config").write_text("")
    monkeypatch.setenv("AWS_DEFAULT_PROFILE", "deleted")
    monkeypatch.setattr(cli, "rpc", lambda op, **kw: broker.dispatch(op, kw, AGENT))
    monkeypatch.setattr(cli, "terminal", lambda: True)
    monkeypatch.setattr(integrations, "check", lambda: ["create_task"] * 6)
    out = ANSI.sub("", CliRunner().invoke(app, ["doctor"]).output)
    for text in (
        "AWS account       123456789012",
        "Agent tools       6 available",
        "AWS variables     AWS_DEFAULT_PROFILE",
        "Agents can read   ~/.aws/config",
        "! Apps running as you can still use this profile directly.",
    ):
        assert text in out
    assert "{" not in out
    assert "deleted" not in out


def test_preview_lists_every_selected_agent(broker, monkeypatch, tmp_path):
    keys(monkeypatch, ENTER, ENTER)
    assert run("--no-agents")[0].exit_code == 0
    integrations.install("codex", integrations.plan("codex"))
    broker.put("clients", ["codex"])
    monkeypatch.setattr(integrations, "installed", lambda n: n in ("codex", "gemini"))
    keys(monkeypatch, ENTER)  # accept the picker: Codex and the new Gemini CLI
    result, out = run(input="\n")
    assert result.exit_code == 0, out
    assert "  Codex             ~/.codex/config.toml\n" in out
    assert "  Gemini CLI        ~/.gemini/settings.json, ~/.gemini/skills/narrowkey/SKILL.md" in out


def test_form_has_no_fields_and_accept_approves():
    from types import SimpleNamespace

    from mcp import types

    from narrowkey.local import inline

    msg = {
        "operation": "task",
        "principal": WHO,
        "task": {
            "goal": "g",
            "deadline": "2026-12-21T14:30:00+00:00",
            "destination": "process",
            "scope": {"statements": []},
        },
    }
    _, schema, label = inline.form(msg)
    assert schema == {"type": "object", "properties": {}}
    assert inline.approved(types.ElicitResult(action="accept", content={}), label)
    assert inline.approved(types.ElicitResult(action="accept"), label)
    for action in ("decline", "cancel"):
        assert not inline.approved(types.ElicitResult(action=action), label)
    assert not inline.approved(SimpleNamespace(action="accept"), label)


def test_grant_reply_gives_run_command_instead_of_profile(monkeypatch):
    import shlex
    import shutil

    monkeypatch.setattr(shutil, "which", lambda _: None)
    import sys

    from narrowkey.local import client

    reply = client.with_run(
        {"status": "approved", "result": {"grant_id": "g-1", "profile": "narrowkey-g-1"}}
    )
    run = reply["result"]["run"]
    assert "profile" not in reply["result"]
    words = shlex.split(run)
    assert words[-4:] == ["exec", "--grant", "g-1", "--"]
    assert words[0].startswith(str(Path(sys.executable).parent))


def test_run_uses_bare_narrowkey_when_path_finds_this_install(monkeypatch):
    import shutil

    from narrowkey.local import client

    script = Path(sys.executable).with_name("narrowkey")
    monkeypatch.setattr(shutil, "which", lambda _: str(script))
    assert client.launcher() == ["narrowkey"]
    monkeypatch.setattr(shutil, "which", lambda _: "/elsewhere/narrowkey")
    assert client.launcher() == [str(script)]
    listed = client.with_run({"grants": [{"grant_id": "g-2", "profile": "p"}, {"grant_id": "g-3"}]})
    assert "run" in listed["grants"][0]
    assert "run" not in listed["grants"][1]


def test_form_names_several_permissions_in_its_first_two_lines():
    from narrowkey.local import inline

    statement = {"actions": ["s3:GetObject"], "region": "ap-south-1"}
    msg = {
        "operation": "grant",
        "principal": WHO,
        "task": {"goal": "Explore S3", "destination": "process"},
        "blocking": [{"index": 1}, {"index": 2}],
        "request": {
            "justification": "j",
            "seconds": 300,
            "statements": [
                {
                    "actions": ["s3:ListBucket"],
                    "resources": ["arn:aws:s3:::b"],
                    "region": "ap-south-1",
                },
                {**statement, "resources": ["arn:aws:s3:::b/data/*"]},
                {**statement, "resources": ["arn:aws:s3:::b/logs/*"]},
            ],
        },
    }
    first, second = inline.form(msg)[0].splitlines()[:2]
    assert first == "Narrowkey access request: List bucket, Get object"
    assert second == "Needs approval: s3:GetObject, arn:aws:s3:::b/data/*, ap-south-1 and 1 more"
