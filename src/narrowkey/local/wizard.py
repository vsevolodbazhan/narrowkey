"""Build a proposed policy with the same validation as a file submitted to the broker."""

import os
import re
from pathlib import Path

import botocore.session
import typer

from . import ui
from .iam import Statement, regions
from .policy import Policy
from .schema import Error, dumps, parse, require


def profile_choice():
    # Reading configured profile names does not start a credential provider.
    profiles = botocore.session.get_session().full_config.get("profiles", {})
    names = [
        name
        for name, p in profiles.items()
        if re.fullmatch(r"[\w.@+=,-]{1,128}", name)
        and {"login_session", "sso_start_url", "sso_session"}.intersection(p)
    ]
    preferred = os.getenv("AWS_PROFILE") or os.getenv("AWS_DEFAULT_PROFILE") or "default"
    names.sort(key=lambda name: (name != preferred, name))
    if names:
        index = ui.choose("AWS profile", [*names, "Enter another profile"])
        if index < len(names):
            name = names[index]
            return name, profiles[name].get("region")
    name = typer.prompt("  AWS profile")
    return name, profiles.get(name, {}).get("region")


def region_choice(suggestion):
    default = suggestion or os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION")
    if default not in regions():
        default = None
    while True:
        value = typer.prompt("  AWS sign-in region", default=default)
        if value in regions():
            return value
        typer.secho("  Enter an AWS region such as eu-west-1.", fg="yellow")


def select_regions(home):
    while True:
        answer = typer.prompt("  Regions agents can use", default=home)
        values = list(dict.fromkeys(re.split(r"[,\s]+", answer.strip())))
        if all(regions().get(r) == regions()[home] for r in values):
            return values
        typer.secho(
            "  Use region names from the same AWS partition, separated by commas.", fg="yellow"
        )


def read_scope(account, allowed, review):
    while True:
        action = typer.prompt(
            "  IAM read or list action" if review else "  IAM action", default="s3:GetObject"
        )
        region = allowed[0] if len(allowed) == 1 else allowed[ui.choose("Endpoint region", allowed)]
        arn = typer.prompt(
            "  Resource ARN, ARN prefix ending in *, or * for an all-resource action"
        )
        raw = {"actions": [action], "region": region, "resources": [arn]}
        if action in {"s3:ListBucket", "s3:ListBucketVersions"}:
            raw["prefix"] = typer.prompt("  Directory prefix ending in /")
        try:
            permission = Statement.parse(raw, account)
            if permission.risk() == "deny":
                typer.secho("  Narrowkey blocks this action. Choose another action.", fg="yellow")
                continue
            if permission.risk() == "allow" or not review:
                return raw, permission
        except ValueError, Error:
            pass
        typer.secho(
            "  Check the action, account, region and ARN. AI review requires an eligible read.",
            fg="yellow",
        )


def proposal(account, home):
    mode = ui.choose(
        "How should Narrowkey decide requests?",
        ["Ask me each time", "Use an AI reviewer", "Configure custom rules"],
    )
    if mode == 2 and ui.choose("Custom rules", ["Build rules here", "Load a policy file"]):
        path = Path(typer.prompt("  Policy file", type=str)).expanduser()
        require(path.stat().st_size <= 65536)
        text = path.read_text()
        policy = Policy(parse(text, True))
        require(policy.account == account and policy.home == home, "identity_mismatch")
        return text
    allowed = select_regions(home)
    data = {
        "version": 2,
        "scope_source": "task",
        "account": account,
        "sts_region": home,
        "regions": allowed,
        "defaults": {"decision": "ask"},
    }
    if mode:
        data["scope_source"] = "policy"
        if mode == 1:
            data["reviewer"] = {
                "provider": "openrouter",
                "model": typer.prompt("  OpenRouter model ID"),
            }
            typer.echo("  The owner enters the API key when approving this policy.")
        permissions = {}
        rules = []
        while True:
            name = f"scope-{len(permissions) + 1}"
            st, perm = read_scope(account, allowed, mode == 1)
            if mode == 1:
                decision = "review"
            else:
                decisions = ["ask", "deny"]
                if perm.risk() == "allow":
                    decisions.append("allow")
                choice = ui.choose(
                    "Decision", ["Ask me", "Deny", "Allow automatically"][: len(decisions)]
                )
                decision = decisions[choice]
            permissions[name] = [st]
            rules.append({"permissions": name, "decision": decision})
            if not typer.confirm("  Add another permission?", default=False):
                break
        data.update(permissions=permissions, ceiling=list(permissions), rules=rules)
        typer.echo(
            "  Only the listed permissions can be requested. Critical access needs approval."
        )
    Policy(data)
    return dumps(data)
