"""Public commands for the local Development broker."""

import json
import sys
from functools import wraps
from pathlib import Path
from typing import Annotated

import click
import typer
from typer.core import TyperCommand

from narrowkey import __version__
from narrowkey.local import client, integrations, setup, transport
from narrowkey.local.broker import TRUST_NOTE
from narrowkey.local.schema import Error, parse, require
from narrowkey.local.transport import rpc

app = typer.Typer(no_args_is_help=True, pretty_exceptions_enable=False, add_completion=False)
JsonFile = Annotated[Path | None, typer.Option("--json")]


def show(response):
    typer.echo(json.dumps(response, ensure_ascii=True))
    if "error" in response:
        raise typer.Exit(1)


class StrictCommand(TyperCommand):
    def parse_args(self, ctx, args):
        options = set()
        for part in args:
            if part == "--":
                break
            if part.startswith("--"):
                key = part.split("=", 1)[0]
                if key in options:
                    ctx.fail(f"Repeated option {key}")
                options.add(key)
        if self.name == "exec" and "--help" not in options:
            if "--" not in args:
                ctx.fail("Use --grant ID -- COMMAND")
            prefix = args[: args.index("--")]
            if not (
                (len(prefix) == 2 and prefix[0] == "--grant")
                or (len(prefix) == 1 and prefix[0].startswith("--grant="))
            ):
                ctx.fail("Expected only --grant ID before --")
        return super().parse_args(ctx, args)


def command(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Error as exc:
            show({"error": str(exc)})
        except OSError, EOFError:
            show({"error": "local_io_failed", "hint": "Check files and run narrowkey serve."})

    return app.command(cls=StrictCommand)(wrapped)


@app.callback()
def main():
    """Manage AWS access for local agents. Development preview."""


@app.command()
def version():
    typer.echo(__version__)


@app.command(context_settings={"ignore_unknown_options": True, "allow_extra_args": True})
def run():
    """The Docker launcher is available in the separate v0.1 release."""
    typer.echo("For the Docker launcher, pin narrowkey==0.1.*. For local use, run narrowkey setup.")
    raise typer.Exit(2)


@command
def serve():
    """Start the broker in the foreground. Restart signs out."""
    transport.serve()


@command
def mcp():
    """Start the credential-free MCP stdio adapter."""
    client.mcp_server().run()


@app.command(cls=StrictCommand)
def approve():
    """Pair this dedicated interactive terminal with the broker."""
    try:
        setup.approve()
    except (Error, OSError, EOFError) as exc:
        setup_error(exc)


@command
def doctor():
    """Report local broker and AWS bypass risks without printing credentials."""
    diagnostic = setup.diagnostic()
    try:
        diagnostic.update(rpc("status"))
        if diagnostic.get("principal"):
            diagnostic["warning"] += f" {TRUST_NOTE}"
        diagnostic["tools"] = integrations.check()
    except OSError:
        diagnostic.update(error="broker_offline")
    show(diagnostic)


@command
def login(profile: str = "default"):
    """Propose an AWS profile for approval."""
    show(rpc("login", profile=profile))


@command
def catalog(action: str):
    """Refresh AWS data with owner approval. Check progress with status --request."""
    require(action == "refresh")
    show(rpc("refresh"))


@command
def logout():
    """Sign out of Narrowkey. This leaves the AWS credential cache intact."""
    result = rpc("logout")
    if "error" not in result:
        typer.echo("Signing out of Narrowkey leaves cached AWS credentials in place.", err=True)
    show(result)


@command
def lock():
    show(rpc("lock"))


@command
def close(task_id: str):
    show(rpc("close", task_id=task_id))


@command
def audit(task_id: str):
    show(rpc("audit", task_id=task_id))


@command
def status(task: str | None = None, request: str | None = None):
    require(not (task and request))
    if task:
        show(rpc("get_task", task_id=task))
    elif request:
        show(rpc("get_request", request_id=request))
    else:
        show(rpc("status"))


@command
def grants(task: str = typer.Option(...)):
    show(rpc("list_grants", task_id=task))


def read_input(path):
    if path:
        with path.open("rb") as f:
            return parse(f.read(65537))
    return parse(sys.stdin.buffer.read(65537))


@command
def propose(json_file: JsonFile = None):
    """Propose an AWS task from JSON on stdin or --json FILE."""
    show(rpc("create_task", **read_input(json_file)))


@command
def request(json_file: JsonFile = None, task: str | None = None, full: bool = False):
    """Request access from JSON on stdin or --json FILE."""
    data = read_input(json_file)
    if task:
        require("task_id" not in data)
        data["task_id"] = task
    if full:
        require("mode" not in data)
        data["mode"] = "full"
    show(rpc("request_access", **data))


@command
def resume(task: str | None = None, all_tasks: Annotated[bool, typer.Option("--all")] = False):
    require(bool(task) != all_tasks)
    show(rpc("resume", **({"task_id": task} if task else {"all": True})))


@command
def unlock(
    duration: str = typer.Option(...),
    task: str | None = None,
    globally: Annotated[bool, typer.Option("--global")] = False,
    full: bool = False,
    task_scope: bool = False,
    statement: int | None = None,
    set_name: Annotated[str | None, typer.Option("--set")] = None,
    resource: str | None = None,
    read: bool = False,
):
    """Propose a time-limited delegation. Only the owner terminal can approve."""
    options = {
        "task_id": task,
        "global": globally,
        "full": full,
        "statement": statement,
        "set": set_name,
        "task_scope": task_scope,
        "resource": resource,
        "read": read,
    }
    show(
        rpc(
            "unlock",
            duration=duration,
            **{k: v for k, v in options.items() if v is not None and v is not False},
        )
    )


@command
def policy(action: str, file: Path | None = None):
    """Show, edit, validate or apply an owner policy."""
    if action == "show" and not file:
        show(rpc("policy_show"))
    elif action == "edit" and not file:
        text = click.edit(json.dumps(rpc("policy_show"), indent=2))
        if text:
            show(rpc("policy_apply", candidate=text))
    else:
        if not file or action not in ("validate", "apply"):
            raise Error("invalid_request")
        require(file.stat().st_size <= 65536)
        show(rpc("policy_" + action, candidate=file.read_text()))


def setup_error(exc):
    reasons = {
        "owner_offline": "Connect an owner terminal with narrowkey approve.",
        "provider_failed": "Check your AWS sign-in and profile, then try again.",
        "pairing_failed": "That recovery code did not match. Try again.",
        "already_paired": "An owner terminal is already connected.",
        "rate_limited": "Wait a minute before trying again.",
        "code_mismatch": "The recovery code did not match.",
        "denied": "The owner declined the request.",
        "approval_timeout": "The approval expired. Please try again.",
        "invalid_request": "Check your profile, region and policy settings.",
        "identity_mismatch": "The policy must match your AWS account and sign-in region.",
        "terminal_required": "Open an interactive terminal to continue.",
        "unknown_agent": "Choose codex, claude, gemini, opencode, claude-desktop or t3.",
    }
    message = reasons.get(str(exc), str(exc).replace("_", " "))
    typer.secho(f"  {message}", fg="red", err=True)
    raise typer.Exit(1)


@app.command(name="rotate-code", cls=StrictCommand)
def rotate_code():
    """Replace a recovery code through the paired owner interface."""
    try:
        typer.echo("Confirm the new code in the paired owner terminal.")
        require(
            rpc("status").get("approval_ui") == 2,
            "Restart the updated broker before rotating the code.",
        )
        result = setup.await_result(rpc("rotate"))
        require(result.get("rotated"), "Restart the updated broker and try again.")
        typer.secho("  ✓ Recovery code replaced", fg="green")
    except (Error, OSError) as exc:
        setup_error(exc)


@app.command(name="setup", cls=StrictCommand)
def onboard(agents: str | None = None, no_agents: bool = False):
    """Connect AWS, choose how to approve requests and configure agents."""
    try:
        require(not (agents and no_agents))
        setup.setup(agents, no_agents)
    except (Error, OSError, ValueError, KeyError) as exc:
        setup_error(exc)


@app.command(
    name="exec",
    cls=StrictCommand,
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def execute(ctx: typer.Context, grant: str = typer.Option(...)):
    """Run a CLI or SDK program with --grant ID -- COMMAND [ARGS...]."""
    try:
        raise typer.Exit(client.execute(grant, ctx.args))
    except (Error, OSError) as exc:
        show({"error": str(exc)})


@command
def uninstall():
    """Stop the broker after owner approval and unregister the managed service."""
    result = setup.await_result(rpc("uninstall"))
    integrations.remove()
    setup.unregister()
    show(result)
