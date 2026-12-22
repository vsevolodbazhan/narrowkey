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
from narrowkey.local import client, integrations, setup, transport, ui
from narrowkey.local.broker import TRUST_NOTE
from narrowkey.local.presentation import literal
from narrowkey.local.schema import Error, parse, reply, require
from narrowkey.local.transport import rpc

app = typer.Typer(no_args_is_help=True, pretty_exceptions_enable=False, add_completion=False)
JsonFile = Annotated[Path | None, typer.Option("--json")]
JsonFlag = Annotated[bool, typer.Option("--json")]


def terminal():
    return sys.stdout.isatty()


def show(response):
    response = client.with_run(response)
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
            show(reply(exc))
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


@app.command(cls=StrictCommand)
def serve():
    """Start the broker in the foreground. Restart signs out."""
    try:
        transport.serve()
    except (Error, OSError) as exc:
        message = REASONS.get(str(exc), str(exc))
        typer.echo(f"Narrowkey could not start: {message}", err=True)
        raise typer.Exit(1) from None


@command
def mcp(client_name: Annotated[str | None, typer.Option("--client")] = None):
    """Start the credential-free MCP stdio adapter."""
    client.mcp_server(client_name).run()


@app.command(cls=StrictCommand)
def approve():
    """Decide requests from the terminal and from clients without approval forms."""
    friendly(setup.approve)


@command
def doctor(as_json: JsonFlag = False):
    """Report local broker and AWS bypass risks without printing credentials."""
    diagnostic = setup.diagnostic()
    try:
        diagnostic.update(rpc("status"))
        diagnostic["tools"] = integrations.check()
    except OSError, Error:
        diagnostic.setdefault("error", "broker_offline")
    if as_json or not terminal():
        if diagnostic.get("principal"):
            diagnostic["warning"] += f" {TRUST_NOTE}"
        show(diagnostic)
    else:
        setup.checkup(diagnostic, setup.safe_policy())


@app.command(cls=StrictCommand)
def login():
    """Sign in again with the profile chosen in setup."""
    friendly(setup.login)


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
def status(task: str | None = None, request: str | None = None, as_json: JsonFlag = False):
    """Show the service state. Machines get JSON with --json or when output is piped."""
    require(not (task and request))
    if task:
        show(rpc("get_task", task_id=task))
    elif request:
        show(rpc("get_request", request_id=request))
    elif as_json or not terminal():
        show(rpc("status"))
    else:
        setup.overview(rpc("status"), setup.safe_policy())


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


def apply_policy(text):
    """Apply directly from an interactive terminal. Otherwise ask the owner terminal."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        show(rpc("policy_apply", candidate=text))
        return
    if not ui.confirm("Apply this policy? New rules close tasks they no longer cover."):
        raise typer.Exit(1)
    show(transport.owner("policy_apply", candidate=text))


@command
def policy(action: str, file: Path | None = None):
    """Show, edit, validate or apply an owner policy."""
    if action == "show" and not file:
        show(rpc("policy_show"))
    elif action == "edit" and not file:
        text = click.edit(json.dumps(rpc("policy_show"), indent=2))
        if text:
            apply_policy(text)
    else:
        if not file or action not in ("validate", "apply"):
            raise Error("invalid_request")
        require(file.stat().st_size <= 65536)
        if action == "apply":
            apply_policy(file.read_text())
        else:
            show(rpc("policy_validate", candidate=file.read_text()))


REASONS = {
    "broker_already_running": "Another Narrowkey service is already running.",
    "unsupported_state": "This version of Narrowkey cannot read the saved settings.",
    "unsafe_state": "The Narrowkey state folder must be private to your user.",
    "owner_offline": "Nobody is approving. Run narrowkey approve in a terminal.",
    "already_paired": "Another terminal is already approving requests.",
    "terminal_required": "Run this in an interactive terminal.",
    "login_required": "Your AWS sign-in has expired. Run narrowkey login.",
    "login_in_terminal": "Run narrowkey login in a terminal.",
    "run_setup_first": "Run narrowkey setup first.",
    "profile_not_found": "That AWS profile is gone. Run narrowkey setup to choose another one.",
    "login_failed": "AWS sign-in did not finish. Run narrowkey setup to try again.",
    "aws_cli_required": "Install the AWS CLI, then try again.",
    "profile_conflict": "AWS profile or session conflict. Check ~/.aws/config before you retry.",
    "shared_session": "This SSO session is shared. Choose a separate session for a private move.",
    "profile_not_created": "The AWS CLI did not create that profile.",
    "invalid_profile": "Use letters, digits and . _ - for the profile name.",
    "provider_failed": "AWS sign-in failed. Check the profile, then try again.",
    "identity_mismatch": "The policy must match your AWS account and region.",
    "service_unavailable": "Narrowkey did not start. Run narrowkey doctor for details.",
    "service_stop_failed": "Could not stop Narrowkey. Stop the broker and retry uninstall.",
    "service_start_failed": "Could not start the Narrowkey service. Run narrowkey doctor.",
    "no_service_manager": "Start narrowkey serve in another terminal, then run setup again.",
    "foreground_broker": "Stop narrowkey serve, start it again, then rerun setup.",
    "restart_declined": "Setup needs the new version. Run setup again when you can restart.",
    "unknown_agent": "Choose codex, claude-code, gemini, opencode, t3-code or claude-desktop.",
    "denied": "The request was declined.",
    "approval_timeout": "The approval expired. Please try again.",
}


def explain_scope_denial(detail):
    ui.done(
        f"AWS sign-in succeeded for profile {literal(detail['profile'])}."
        if detail
        else "AWS sign-in succeeded."
    )
    ui.error("AWS denied sts:GetScopedCredentials.")
    if detail:
        ui.row("AWS account", literal(detail["account"]))
        ui.row("Role", literal(detail["role"]))
    typer.echo()
    typer.echo("  Narrowkey needs this permission to limit what agents can do.")
    typer.echo("  Ask your AWS administrator to allow sts:GetScopedCredentials")
    typer.echo("  for this role, or choose another role in narrowkey setup.")


def friendly(fn, *args):
    """Show actionable errors without a stack trace."""
    try:
        return fn(*args)
    except typer.Abort, KeyboardInterrupt, EOFError:
        typer.echo()
        ui.warn("Cancelled.")
        raise typer.Exit(130) from None
    except typer.Exit:
        raise
    except Error as exc:
        if str(exc) == "scoped_credentials_denied":
            explain_scope_denial(exc.detail)
            raise typer.Exit(1) from None
        message = REASONS.get(str(exc), str(exc).replace("_", " ").capitalize() + ".")
    except OSError:
        message = "Could not reach Narrowkey. Run narrowkey doctor for details."
    except Exception as exc:
        message = f"Something went wrong ({type(exc).__name__}). Run narrowkey doctor."
    ui.error(message)
    raise typer.Exit(1)


@app.command(name="setup", cls=StrictCommand)
def onboard(agents: str | None = None, no_agents: bool = False):
    """Connect AWS, choose how to approve requests and configure agents."""
    if agents and no_agents:
        raise typer.BadParameter("Use --agents or --no-agents, not both.")
    friendly(setup.setup, agents, no_agents)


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
        show(reply(exc))


@app.command(cls=StrictCommand)
def uninstall():
    """Undo setup. Remove managed MCP entries and skills and restore a moved AWS profile."""
    friendly(setup.uninstall)
