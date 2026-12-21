"""Setup questions. Policies built here pass the same validation as a file sent to the broker."""

import os
import re
import subprocess  # nosec B404
from pathlib import Path

import botocore.session
import typer

from . import ui
from .policy import Policy
from .schema import Error, dumps, parse, require

NAME = re.compile(r"[\w.@+=,-]{1,128}")


def profiles():
    # Reading configured profile names does not start a credential provider.
    found = botocore.session.get_session().full_config.get("profiles", {})
    return {
        name: p
        for name, p in found.items()
        if NAME.fullmatch(name) and {"login_session", "sso_start_url", "sso_session"} & set(p)
    }


URL = re.compile(r"https://\S+")


def aws_cli():
    # NARROWKEY_AWS_CLI lets tests use a fake CLI instead of opening a browser.
    paths = (os.environ.get("NARROWKEY_AWS_CLI", ""), "/usr/local/bin/aws", "/opt/homebrew/bin/aws")
    found = next((p for p in (*paths, "/usr/bin/aws") if p and Path(p).is_file()), None)
    if found is None:
        raise Error("aws_cli_required")
    return found


def new_profile(heading=True):
    """Create a profile with aws login. Keep its questions and messages out of the screen."""
    if heading:
        ui.title("AWS profile")
    name = typer.prompt("  Name for the new profile", default="narrowkey").strip()
    require(NAME.fullmatch(name), "invalid_profile")
    found = profiles()
    if name in found:
        ui.done(name)
        return name, found[name].get("region")
    region = os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "us-east-1"
    typer.echo("  Opening the browser to sign in…")
    command = [aws_cli(), "login", "--profile", name, "--region", region, "--no-cli-pager"]
    output = []
    with subprocess.Popen(  # noqa: S603  # nosec B603
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    ) as process:
        for line in process.stdout or ():
            output.append(line.rstrip())
            for link in URL.findall(line):
                ui.row("", typer.style(link, dim=True), 4)
    if process.returncode != 0:
        last = next((line for line in reversed(output) if line.strip()), "")
        if last:
            ui.error(last[:300])
        raise Error("login_failed")
    found = profiles()
    require(name in found, "profile_not_created")
    ui.done("Signed in")
    return name, found[name].get("region")


def profile_choice():
    found = profiles()
    preferred = os.getenv("AWS_PROFILE") or os.getenv("AWS_DEFAULT_PROFILE") or "default"
    names = sorted(found, key=lambda name: (name != preferred, name))
    if not names:
        return new_profile()
    index = ui.choose("AWS profile", [*names, "Sign in to another account"])
    if index == len(names):
        return new_profile()
    return names[index], found[names[index]].get("region")


GIVEN = {}


def reviewer_key(optional=False):
    """Ask once per setup run. A restart clears the key, and Decisions may need it again.
    With optional, an empty answer returns "" so setup can go on without the reviewer."""
    if "key" in GIVEN:
        return GIVEN["key"]
    typer.echo("  OpenRouter receives the task goal, scope, request and evidence.")
    found = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if found and ui.confirm("Use OPENROUTER_API_KEY from your shell?", default=True):
        GIVEN["key"] = found
        return found
    label = "  OpenRouter key (Enter to skip)" if optional else "  OpenRouter key"
    key = typer.prompt(label, hide_input=True, default="" if optional else None, show_default=False)
    if key.strip():
        GIVEN["key"] = key.strip()
    return key.strip()


def reviewer_model(key):
    """Ask until OpenRouter lists the model as a chat model with structured output or a
    decisions model. If OpenRouter cannot be reached, accept the name as typed."""
    from . import reviewer

    try:
        decisions, chat = reviewer.catalog(key)
    except Error as exc:
        ui.warn(f"Could not check the model: {exc.detail}")
        return typer.prompt("  OpenRouter model")
    while True:
        model = typer.prompt("  OpenRouter model").strip()
        if model in decisions or model in chat:
            return model
        ui.warn(
            "OpenRouter has no chat model with structured output or decisions model by that name."
        )


def policy_file(account, home):
    while True:
        path = Path(typer.prompt("  Policy file")).expanduser()
        try:
            require(path.is_file() and path.stat().st_size <= 65536, "invalid_policy_file")
            text = path.read_text()
            policy = Policy(parse(text, True))
            require(policy.account == account and policy.home == home, "identity_mismatch")
            return text, reviewer_key() if policy.reviewer else None
        except (Error, ValueError, OSError) as exc:
            reason = (
                "It must match this account and region." if str(exc) == "identity_mismatch" else ""
            )
            ui.warn(f"Could not use that file. {reason}".rstrip())


def proposal(account, home):
    """Return (policy text, reviewer key or None)."""
    mode = ui.choose(
        "How should Narrowkey decide requests?",
        [
            "Ask me each time",
            "Approve low-risk access automatically",
            "Use an AI reviewer",
            "Configure custom rules",
        ],
    )
    if mode == 3:
        return policy_file(account, home)
    data = {
        "version": 2,
        "scope_source": "task",
        "account": account,
        "sts_region": home,
        "defaults": {"decision": "ask"},
    }
    key = None
    if mode == 1:
        data["defaults"] = {"decision": "allow"}
    if mode == 2:
        key = reviewer_key()
        model = reviewer_model(key)
        data["reviewer"] = {"provider": "openrouter", "model": model}
        data["defaults"] = {"decision": "review", "manual_fallback": True}
    Policy(data)
    return dumps(data), key
