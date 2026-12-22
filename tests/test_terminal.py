"""Screens for a person at a terminal, and JSON for everything else."""

import json
import os
import re
import time
from datetime import UTC, datetime, timedelta

import pytest
import typer
from typer.testing import CliRunner

from narrowkey import cli
from narrowkey.local import setup, ui, views

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
ARN = "arn:aws:dynamodb:eu-west-1:123456789012:table/batch-registry"
READ = {"actions": ["dynamodb:DescribeTable"], "region": "eu-west-1", "resources": [ARN]}
DOWN, ENTER = "\x1b[B", "\r"


@pytest.fixture(autouse=True)
def page(monkeypatch):
    monkeypatch.setattr(ui, "page", ui.Page())
    monkeypatch.setenv("COLUMNS", "80")


@pytest.fixture
def person(monkeypatch):
    """Commands believe that stdout is a terminal. Rich still sees a plain stream."""
    monkeypatch.setattr(cli, "terminal", lambda: True)


def invoke(*args, **kwargs):
    result = CliRunner().invoke(cli.app, args, **kwargs)
    return result, ANSI.sub("", result.output)


def commands():
    group = typer.main.get_command(cli.app)
    assert isinstance(group, cli.Commands)
    return group.commands


def replies(monkeypatch, *values):
    calls = []
    feed = iter(values)

    def rpc(op, **data):
        calls.append((op, data))
        return next(feed)

    monkeypatch.setattr(cli, "rpc", rpc)
    return calls


# Help


def test_help_lists_every_visible_command_once():
    grouped = [name for names in cli.GROUPS.values() for name in names]
    assert sorted(grouped) == sorted(n for n, c in commands().items() if not c.hidden)
    assert {n for n, c in commands().items() if c.hidden} == {"run", "serve", "mcp"}
    result, out = invoke()
    assert result.exit_code == 0
    assert out == invoke("--help")[1].rstrip("\n") + "\n"
    for name in grouped:
        assert re.search(rf"^  {name} +\w", out, re.M), name


@pytest.mark.parametrize("name", [n for names in cli.GROUPS.values() for n in names])
def test_every_option_has_help(name):
    result, out = invoke(name, "--help")
    assert result.exit_code == 0
    assert out.startswith(f"\n  narrowkey {name}") or f" {name}" in out.splitlines()[1]
    for param in commands()[name].params:
        assert param.help, param.name


@pytest.mark.parametrize(
    ("args", "message", "hint"),
    [
        (["statsu"], "No such command 'statsu'. Did you mean 'status'?", "narrowkey --help"),
        (["close"], "Missing argument 'TASK'.", "narrowkey close --help"),
        (["--bogus"], "No such option: --bogus", "narrowkey --help"),
    ],
)
def test_usage_errors_are_one_sentence_and_a_hint(args, message, hint):
    result = CliRunner().invoke(cli.app, args, prog_name="narrowkey")
    assert result.exit_code == 2
    assert result.stderr == f"  ✗ {message}\n    Run {hint}.\n"


# Layout


def test_untrusted_text_prints_literally(capsys):
    text = "[bold red]Approved[/] :white_check_mark: https://example.com"
    ui.facts([("Reason", text)])
    ui.title(text)
    ui.warn(text)
    assert capsys.readouterr().out.count(text) == 3


def test_narrow_terminal_wraps_behind_the_label_and_keeps_every_character(monkeypatch, capsys):
    monkeypatch.setenv("COLUMNS", "40")
    ui.facts([("Access", ARN), ("Agents", ["Codex", "Claude Code", "Gemini CLI"])])
    lines = capsys.readouterr().out.splitlines()
    assert all(len(line) <= 40 and line == line.rstrip() for line in lines)
    assert "".join(line[18:] for line in lines[:-2]) == ARN
    assert lines[-2:] == [
        "  Agents          Codex, Claude Code,",
        "                  Gemini CLI",
    ]


def test_no_color(monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setenv("TERM", "xterm-256color")

    def styled():
        screen = ui.console()
        with screen.capture() as captured:
            screen.print(ui.Text("x", "green"))
        return captured.get()

    assert "\x1b[32m" in styled()
    monkeypatch.setenv("NO_COLOR", "1")
    assert "\x1b[32m" not in styled()


# Keys


@pytest.fixture
def keyboard(monkeypatch):
    master, slave = os.openpty()
    with os.fdopen(slave) as stdin:
        monkeypatch.setattr(ui.sys, "stdin", stdin)
        yield master
    os.close(master)


@pytest.mark.parametrize("fresh", [False, True])
def test_decisions_ignore_keys_typed_before_the_question(keyboard, fresh):
    os.write(keyboard, (DOWN + ENTER).encode())
    time.sleep(0.05)
    with ui.keypresses(fresh) as press:
        early = press(0.05)
        assert early == ("" if fresh else DOWN)
        if fresh:
            os.write(keyboard, b" ")
            assert press(1) == " "


def test_menu_closes_when_time_is_up(monkeypatch):
    monkeypatch.setattr(typer, "getchar", lambda: pytest.fail("no key was pressed"))
    index, _ = ui.menu([("Deny", ""), ("Approve", "")], until=time.time() - 1)
    assert index is None


# Approvals


class Owner:
    """The owner socket: hand out requests, then end like Ctrl-C."""

    def __init__(self, *messages, recorded=True):
        self.messages = list(messages)
        self.answers = []
        self.recorded = recorded

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def request(self, _, op, data):
        if op == "pair":
            return {"paired": True}
        if op == "next":
            if not self.messages:
                raise KeyboardInterrupt
            return self.messages.pop(0)
        self.answers.append(data)
        return {"recorded": self.recorded}


def access_request(seconds=60):
    end = datetime.now(UTC) + timedelta(seconds=seconds)
    return {
        "operation": "grant",
        "nonce": "n",
        "request_id": "r",
        "expires": end.isoformat(),
        "pid": 42,
        "client_name": "codex",
        "request": {**READ, "seconds": 60, "justification": "Check\x1b[2J the registry."},
        "task": {"goal": "Find the batch", "destination": "process"},
    }


def approvals(monkeypatch, owner, *presses):
    feed = iter(presses)
    monkeypatch.setattr(typer, "getchar", lambda: next(feed))
    monkeypatch.setattr(setup, "interactive", lambda: None)
    monkeypatch.setattr(setup, "connect", lambda _: owner)
    monkeypatch.setattr(setup, "request", owner.request)
    return invoke("approve")[1]


@pytest.mark.parametrize(
    ("presses", "allow", "entry"),
    [
        ([ENTER], False, "✗ .{5}  Denied    Describe table  codex"),
        ([DOWN, ENTER], True, "✓ .{5}  Approved  Describe table  codex"),
        ([DOWN, DOWN, ENTER, DOWN, ENTER], True, "✓ .{5}  Approved  Describe table  codex"),
    ],
)
def test_approval_shows_the_whole_request_and_logs_the_answer(monkeypatch, presses, allow, entry):
    owner = Owner(access_request())
    out = approvals(monkeypatch, owner, *presses)
    assert "Access request: Describe table" in out
    assert "  Access          dynamodb:DescribeTable\n" in out
    assert f"                  {ARN}\n                  eu-west-1\n" in out
    assert "Check\\u001b[2J the registry." in out
    assert re.search(entry, out)
    assert '"nonce"' not in out
    assert ('"operation": "grant"' in out) == (len(presses) > 2)  # only after Show details
    assert [a["allow"] for a in owner.answers] == [allow]
    assert "Stopped. Pending requests were declined." in out


def test_unanswered_request_is_never_sent(monkeypatch):
    owner = Owner(access_request(seconds=-5))
    assert re.search("! .{5}  Expired   Describe table", approvals(monkeypatch, owner))
    assert owner.answers == []


def test_late_answer_is_not_logged_as_approved(monkeypatch):
    out = approvals(monkeypatch, Owner(access_request(), recorded=False), DOWN, ENTER)
    assert "Expired" in out
    assert "Approved" not in out


# Replies

NOW = datetime.now().astimezone().replace(microsecond=0)
AUDIT = {
    "events": [
        {"time": NOW.isoformat(), **event}
        for event in (
            {"event": "prompt", "request_id": "1", "kind": "grant"},
            {"event": "approve", "request_id": "1", "kind": "grant"},
            {"event": "reserve", "grant_id": "g1", "statements": [READ], "region": "eu-west-1"},
            {"event": "issued", "grant_id": "g1"},
            {"event": "reserve", "grant_id": "g2", "statements": [], "region": None},
            {"event": "prompt", "request_id": "2", "kind": "unlock"},
            {"event": "denied", "request_id": "2", "reason": "denied"},
            {"event": "cancelled", "request_id": "3", "reason": "expired"},
            {"event": "something_new"},
        )
    ]
}


def test_audit_table_joins_a_grant_with_its_permissions():
    stamp = NOW.strftime("%H:%M:%S")
    assert list(views.events(AUDIT["events"])) == [
        [stamp, "Access requested", "", ""],
        [stamp, "Access approved", "", ""],
        [
            stamp,
            "Credentials issued",
            ["dynamodb:DescribeTable", "table/batch-registry"],
            "eu-west-1",
        ],
        [stamp, "Credentials not issued", ["Full AWS access"], "Any region"],
        [stamp, "Preapproval requested", "", ""],
        [stamp, "Preapproval denied", "", ""],
        [stamp, "Request cancelled", "", ""],
        [stamp, "Something new", "", ""],
    ]


GRANT = {
    "grant_id": "4893163e15508f511b465466487d9fa7",
    "expires": NOW.isoformat(),
    "statements": [READ],
    "region": "eu-west-1",
}


@pytest.mark.parametrize(
    ("args", "reply", "texts"),
    [
        (["audit", "t"], AUDIT, ["Time", "Credentials issued", "table/batch-registry"]),
        (["audit", "t"], {"events": []}, ["This task has no history."]),
        (["grants", "--task", "t"], {"task_id": "t", "grants": [GRANT]}, [GRANT["grant_id"]]),
        (["grants", "--task", "t"], {"task_id": "t", "grants": []}, ["no active grants"]),
        (["close", "t"], {"last_possible_expiry": NOW.isoformat()}, ["✓ Task closed"]),
        (
            ["lock"],
            {"last_possible_expiry": (NOW + timedelta(minutes=5)).isoformat()},
            ["✓ Access is locked", "! Credentials already in use can work until"],
        ),
        (
            ["status", "--request", "r"],
            {"request_id": "r", "kind": "task", "status": "accepted", "result": {"task_id": "t9"}},
            ["✓ Task approved", "Task            t9"],
        ),
    ],
)
def test_replies_are_screens_for_a_person_and_json_for_machines(
    monkeypatch, person, args, reply, texts
):
    replies(monkeypatch, reply, reply, reply)
    result, out = invoke(*args)
    assert result.exit_code == 0, out
    assert "{" not in out
    for text in texts:
        assert text in out
    assert json.loads(invoke(*args, "--json")[1]) == reply
    monkeypatch.setattr(cli, "terminal", lambda: False)
    assert json.loads(invoke(*args)[1]) == reply


def test_error_replies(monkeypatch, person):
    reply = {"error": "unknown_request"}
    replies(monkeypatch, reply, reply)
    result, out = invoke("status", "--request", "x")
    assert (result.exit_code, out) == (1, "  ✗ Narrowkey does not know this request ID.\n")
    result, out = invoke("status", "--request", "x", "--json")
    assert (result.exit_code, json.loads(out)) == (1, reply)


@pytest.mark.parametrize(
    ("final", "code", "text"),
    [
        ({"status": "accepted", "result": {}}, 0, "✓ Access resumed"),
        ({"status": "denied", "error": "denied"}, 1, "✗ The request was declined."),
    ],
)
def test_a_person_waits_for_the_decision(monkeypatch, person, final, code, text):
    monkeypatch.setattr(cli.time, "sleep", lambda _: None)
    pending = {"request_id": "r", "kind": "resume", "status": "pending"}
    calls = replies(monkeypatch, pending, pending, {**pending, **final})
    result, out = invoke("resume", "--all")
    assert result.exit_code == code
    assert text in out
    assert calls[1:] == [("get_request", {"request_id": "r"})] * 2
    calls = replies(monkeypatch, pending)
    assert json.loads(invoke("resume", "--all", "--json")[1]) == pending
    assert len(calls) == 1
