"""Setup questions. Policies built here pass the same validation as a file sent to the broker."""

import json
import os
import re
import subprocess  # nosec B404
from http.client import HTTPException, HTTPSConnection
from pathlib import Path

import botocore.session
import typer

from . import custody, ui
from .iam import regions
from .policy import Policy
from .presentation import literal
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


def portal_region(output):
    """Use the last URL AWS rendered when accepting the start URL. Fail open to manual entry."""
    text = re.sub(rb"\x1b\[[0-9;?]*[A-Za-z]", b"", output)
    urls = re.findall(rb"SSO start URL \[None\]: (\S+)", text)
    if not urls:
        return None
    match = re.fullmatch(rb"https://([a-zA-Z0-9-]+\.awsapps\.com)/start/?(?:#.*)?", urls[-1])
    if not match:
        return None
    # Fetch only the public landing page. Never forward URL parameters or follow redirects.
    connection = HTTPSConnection(match[1].decode(), timeout=3)
    try:
        connection.request("GET", "/start/")
        response = connection.getresponse()
        if response.status != 200:
            return None
        env = re.search(
            rb'<script type="application/json" id="env">(.*?)</script>', response.read(65536), re.S
        )
        if env:
            region = json.loads(env[1])["region"]
            if isinstance(region, str) and region in regions():
                return region
    except HTTPException, OSError, ValueError, TypeError, KeyError, RecursionError:
        pass
    finally:
        connection.close()
    return None


def replace(name):
    """Ask before a new sign-in takes the place of the profile that Narrowkey holds."""
    return ui.confirm(f"Replace {literal(name)}? Narrowkey forgets its current AWS sign-in.")


def new_profile():
    """Create a named profile with the interactive SSO wizard or console login."""
    method = ui.choose(
        "How do you sign in?", ["AWS access portal (SSO)", "AWS console"], label="Sign-in"
    )
    session = botocore.session.get_session()
    taken = set(session.available_profiles)
    sessions = session.full_config.get("sso_sessions", {}) if method == 0 else {}
    held = private_session = None
    if moved := custody.moved():
        held = moved["profile"]
        if method == 0 and moved.get("sso_token"):
            private_session = custody.values(moved["section"]).get("sso_session")
    while True:
        default = None if "narrowkey" in {*taken, held} else "narrowkey"
        name = ui.ask(
            "Name for the new profile", default=default, show_default=bool(default), suffix=": "
        )
        require(NAME.fullmatch(name) and not name.startswith("-"), "invalid_profile")
        if name in taken:
            ui.warn(f"{name} is already in ~/.aws/config. Use a different name.")
            continue
        if name == held:
            if not replace(name):
                continue
        elif name == private_session:
            ui.warn(f"Narrowkey holds an SSO session named {name}. Use a different name.")
            continue
        if name in sessions:
            portal = literal(sessions[name].get("sso_start_url", "unknown portal"))
            if not ui.confirm(f"Reuse the existing SSO session {name} for {portal}?", False):
                continue
        break
    if method == 0:
        status = ui.indented_command(
            [aws_cli(), "configure", "sso", "--profile", name, "--no-cli-pager"],
            prompts={
                b"SSO session name (Recommended):": lambda _, profile=name: profile,
                b"SSO region [None]:": portal_region,
                b"SSO registration scopes [sso:account:access]:": lambda _: "",
                b"CLI default output format (json if not specified) [None]:": lambda _: "",
            },
        )
        require(status == 0, "login_failed")
    else:
        console_login(name)
    found = profiles()
    require(name in found, "profile_not_created")
    ui.done("Profile configured")
    return name, found[name].get("region")


def console_login(name):
    """Keep AWS console login output inside the setup layout."""
    region = os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "us-east-1"
    ui.say("Opening the browser to sign in…")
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
                ui.command(f"    {link}")
    if process.returncode != 0:
        last = next((line for line in reversed(output) if line.strip()), "")
        if last:
            ui.error(last[:300])
        raise Error("login_failed")


def profile_choice():
    found = profiles()
    preferred = os.getenv("AWS_PROFILE") or os.getenv("AWS_DEFAULT_PROFILE") or "default"
    names = sorted(found, key=lambda name: (name != preferred, name))
    if not names:
        return new_profile()
    held = (custody.moved() or {}).get("profile")
    index = ui.choose(
        "Which AWS profile should Narrowkey use?",
        [*names, "Sign in to another account"],
        label="AWS profile",
    )
    if index == len(names):
        return new_profile()
    name = names[index]
    if name == held and not replace(name):
        raise typer.Abort()
    return name, found[name].get("region")


def policy_file(account, home):
    while True:
        path = Path(ui.ask("Policy file", default=None, suffix=": ")).expanduser()
        try:
            require(path.is_file() and path.stat().st_size <= 65536, "invalid_policy_file")
            text = path.read_text()
            policy = Policy(parse(text, True))
            require(policy.account == account and policy.home == home, "identity_mismatch")
            return text
        except (Error, ValueError, OSError) as exc:
            reason = (
                "It must match this account and region." if str(exc) == "identity_mismatch" else ""
            )
            ui.warn(f"Could not use that file. {reason}".rstrip())


def proposal(account, home):
    """Return the policy text to apply."""
    mode = ui.choose(
        "How should Narrowkey decide requests?",
        ["Ask me each time", "Configure custom rules"],
        label="Decisions",
    )
    if mode == 1:
        return policy_file(account, home)
    data = {
        "version": 2,
        "scope_source": "task",
        "account": account,
        "sts_region": home,
        "defaults": {"decision": "ask"},
    }
    Policy(data)
    return dumps(data)
