"""Setup questions. Policies built here pass the same validation as a file sent to the broker."""

import os
import re
import subprocess  # nosec B404
from pathlib import Path

import botocore.session
import typer

from . import ui
from .iam import regions
from .policy import Policy
from .schema import Error, dumps, parse, require

NAME = re.compile(r"[\w.@+=,-]{1,128}")
COMMON = ("us-east-1", "eu-west-1")


def profiles():
    # Reading configured profile names does not start a credential provider.
    found = botocore.session.get_session().full_config.get("profiles", {})
    return {
        name: p
        for name, p in found.items()
        if NAME.fullmatch(name) and {"login_session", "sso_start_url", "sso_session"} & set(p)
    }


def new_profile():
    name = typer.prompt("  Name for the new profile", default="narrowkey")
    require(NAME.fullmatch(name), "invalid_profile")
    aws = next(
        (
            p
            for p in ("/usr/local/bin/aws", "/opt/homebrew/bin/aws", "/usr/bin/aws")
            if Path(p).is_file()
        ),
        None,
    )
    if aws is None:
        raise Error("aws_cli_required")
    # The AWS CLI asks its own questions in this terminal and writes the profile.
    subprocess.run([aws, "login", "--profile", name], check=False)  # noqa: S603  # nosec B603
    found = profiles()
    require(name in found, "profile_not_created")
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


def region_choice():
    env = os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION")
    options = list(dict.fromkeys([*([env] if env in regions() else []), *COMMON]))
    index = ui.choose("Region", [*options, "Other"])
    if index < len(options):
        return options[index]
    ui.erase(1)  # replace "✓ Other" with the region itself
    while True:
        value = typer.prompt("  Region").strip()
        ui.erase(1)
        if value in regions():
            ui.done(value)
            return value
        typer.secho("  Enter an AWS region such as ap-south-1.", fg="yellow")


def reviewer_key():
    typer.echo("  OpenRouter receives the task goal, scope, request and evidence.")
    return typer.prompt("  OpenRouter key", hide_input=True)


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
            typer.secho(f"  Could not use that file. {reason}".rstrip(), fg="yellow")


def proposal(account, home):
    """Return (policy text, reviewer key or None)."""
    mode = ui.choose(
        "How should Narrowkey decide requests?",
        ["Ask me each time", "Use an AI reviewer", "Configure custom rules"],
    )
    if mode == 2:
        return policy_file(account, home)
    data = {
        "version": 2,
        "scope_source": "task",
        "account": account,
        "sts_region": home,
        "regions": [home],
        "defaults": {"decision": "ask"},
    }
    key = None
    if mode == 1:
        model = typer.prompt("  OpenRouter model")
        key = reviewer_key()
        data["reviewer"] = {"provider": "openrouter", "model": model}
        data["defaults"] = {"decision": "review", "manual_fallback": True}
    Policy(data)
    return dumps(data), key
