"""Public commands for the local Development broker."""

import json
import sys
import time
from contextlib import contextmanager
from functools import partial, wraps
from pathlib import Path
from typing import Annotated

import click
import typer
from typer.core import TyperCommand, TyperGroup

from narrowkey import __version__
from narrowkey.local import client, integrations, setup, transport, ui, views
from narrowkey.local.broker import TRUST_NOTE
from narrowkey.local.presentation import literal
from narrowkey.local.schema import Error, parse, reply, require
from narrowkey.local.transport import rpc

# Every command is in one group here, or hidden.
GROUPS = {
    "Start": ("setup", "status", "doctor"),
    "Decide": ("approve", "lock", "resume", "unlock", "policy"),
    "Tasks": ("propose", "request", "exec", "grants", "audit", "close"),
    "Maintain": ("login", "logout", "catalog", "version", "uninstall"),
}


def terminal():
    return sys.stdout.isatty()


# Help and usage errors, in the layout of every other screen


@contextmanager
def usage_errors(ctx=None):
    try:
        yield
    except typer.TyperException as exc:
        ui.error(exc.format_message())
        where = getattr(exc, "ctx", None) or ctx
        ui.say(f"  Run {where.command_path if where else 'narrowkey'} --help.", "dim", err=True)
        raise typer.Exit(exc.exit_code) from None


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

    def format_help(self, ctx, formatter):
        usage = [ctx.command_path]
        optional = []
        rows = []
        for param in self.get_params(ctx):
            name = getattr(param, "metavar", None) or ""
            if param.param_type_name == "option":
                name = " ".join([", ".join(param.opts), *([name] if name else [])])
            if param.required:
                usage.append(name)
            elif param.param_type_name == "argument":
                usage.append(f"[{name}]")
            elif "--help" not in param.opts:
                optional = ["[OPTIONS]"]
            rows.append((name, getattr(param, "help", None) or ""))
        ui.title(" ".join([*usage, *optional, *([self.epilog] if self.epilog else [])]))
        ui.say(self.help or "")
        ui.gap()
        ui.commands(rows)


class Commands(TyperGroup):
    def make_context(self, *args, **kwargs):
        with usage_errors():
            return super().make_context(*args, **kwargs)

    def invoke(self, ctx):
        with usage_errors(ctx):
            return super().invoke(ctx)

    def format_help(self, ctx, formatter):
        for heading, names in GROUPS.items():
            ui.title(heading, after=False)
            ui.commands([(n, (self.commands[n].help or "").split("\n")[0]) for n in names])


app = typer.Typer(
    cls=Commands,
    invoke_without_command=True,
    pretty_exceptions_enable=False,
    add_completion=False,
)


@app.callback()
def main(ctx: typer.Context):
    if ctx.invoked_subcommand is None:
        ctx.get_help()


# Replies: JSON for machines, a screen for a person


def show(response):
    response = client.with_run(response)
    typer.echo(json.dumps(response, ensure_ascii=True))
    if "error" in response:
        raise typer.Exit(1)


def present(response, as_json, view):
    if as_json or not terminal():
        show(response)
    elif "error" in response:
        raise Error(response["error"], response.get("detail"))
    else:
        view(client.with_run(response))


def decided(response, as_json, view):
    """A person waits here for the decision. A machine gets the pending request."""
    if terminal() and not as_json and response.get("status") == "pending":
        with ui.working("Waiting for approval"):
            while response.get("status") == "pending":
                time.sleep(0.5)
                response = rpc("get_request", request_id=response["request_id"])
    present(response, as_json, view)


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
    "approval_timeout": "Nobody answered in time. Please try again.",
    "broker_offline": "Narrowkey is not running. Run narrowkey setup.",
    "cancelled": "The request was cancelled.",
    "expired": "The request or its task has expired.",
    "locked": "Access is locked. Run narrowkey resume --all.",
    "no_policy": "Run narrowkey setup first.",
    "signed_out": "Signed out. Run narrowkey login.",
    "signing_in": "A sign-in is already running. Try again in a moment.",
    "unknown_request": "Narrowkey does not know this request ID.",
    "invalid_request": "Narrowkey does not accept this. Check the ID and options.",
    "refresh_pending": "A catalog update is already waiting.",
    "catalog_download_failed": "Could not download the AWS catalog. Please try again.",
}


def explain_scope_denial(detail):
    ui.done(
        f"AWS sign-in succeeded for profile {literal(detail['profile'])}."
        if detail
        else "AWS sign-in succeeded."
    )
    ui.error("AWS denied sts:GetScopedCredentials.")
    if detail:
        ui.gap()
        ui.facts([("AWS account", literal(detail["account"])), ("Role", literal(detail["role"]))])
    ui.gap()
    ui.say(
        "Narrowkey needs this permission to limit what agents can do. "
        "Ask your AWS administrator to allow sts:GetScopedCredentials "
        "for this role, or choose another role in narrowkey setup."
    )


def friendly(fn, *args, **kwargs):
    """Show actionable errors without a stack trace."""
    detail = None
    try:
        return fn(*args, **kwargs)
    except typer.Abort, KeyboardInterrupt, EOFError:
        ui.gap()
        ui.warn("Cancelled.")
        raise typer.Exit(130) from None
    except typer.Exit, typer.TyperException:
        raise
    except Error as exc:
        if str(exc) == "scoped_credentials_denied":
            explain_scope_denial(exc.detail)
            raise typer.Exit(1) from None
        message = REASONS.get(str(exc)) or literal(exc).replace("_", " ").capitalize() + "."
        detail = exc.detail
    except OSError:
        message = "Could not reach Narrowkey. Run narrowkey doctor for details."
    except Exception as exc:
        message = f"Something went wrong ({type(exc).__name__}). Run narrowkey doctor."
    ui.error(message)
    if isinstance(detail, str):
        ui.say(f"  {literal(detail)}", "dim", err=True)
    raise typer.Exit(1)


def command(fn, hidden=False):
    """A command with a machine reply. Its as_json parameter selects JSON in a terminal."""

    @wraps(fn)
    def wrapped(*args, **kwargs):
        if terminal() and kwargs.get("as_json") is False:
            return friendly(fn, *args, **kwargs)
        try:
            return fn(*args, **kwargs)
        except Error as exc:
            show(reply(exc))
        except OSError, EOFError:
            show({"error": "local_io_failed", "hint": "Check files and run narrowkey serve."})

    return app.command(cls=StrictCommand, hidden=hidden)(wrapped)


JsonFlag = Annotated[bool, typer.Option("--json", help="Print JSON, as in a pipe")]
JsonFile = Annotated[
    Path | None, typer.Option("--json", metavar="FILE", help="Read JSON from a file, not stdin")
]
TaskOption = Annotated[str | None, typer.Option("--task", metavar="ID", help="Task ID")]
TaskArgument = Annotated[str, typer.Argument(metavar="TASK", help="Task ID")]


# Start


@app.command(name="setup", cls=StrictCommand)
def onboard(
    agents: Annotated[
        str | None, typer.Option(metavar="NAME", help="Connect one agent, for example codex")
    ] = None,
    no_agents: Annotated[
        bool, typer.Option("--no-agents", help="Leave agent settings as they are")
    ] = False,
):
    """Connect AWS and your agents"""
    if agents and no_agents:
        raise typer.BadParameter("Use --agents or --no-agents, not both.")
    friendly(setup.setup, agents, no_agents)


@command
def status(
    task: TaskOption = None,
    request: Annotated[str | None, typer.Option(metavar="ID", help="Request ID")] = None,
    as_json: JsonFlag = False,
):
    """Show the account, decisions and agents"""
    require(not (task and request))
    if task:
        present(rpc("get_task", task_id=task), as_json, views.task)
    elif request:
        present(rpc("get_request", request_id=request), as_json, views.request)
    else:
        present(rpc("status"), as_json, lambda info: setup.overview(info, setup.safe_policy()))


@command
def doctor(as_json: JsonFlag = False):
    """Find problems and ways around Narrowkey"""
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


# Decide


@app.command(cls=StrictCommand)
def approve():
    """Answer requests in this terminal

    These are requests from the terminal and from clients without approval forms.
    """
    friendly(setup.approve)


@command
def lock(as_json: JsonFlag = False):
    """Stop all new credentials"""
    present(
        rpc("lock"), as_json, views.stopped("Access is locked. Run narrowkey resume --all to undo.")
    )


@command
def resume(
    task: TaskOption = None,
    all_tasks: Annotated[bool, typer.Option("--all", help="Resume every task")] = False,
    as_json: JsonFlag = False,
):
    """Allow access again after a lock"""
    require(bool(task) != all_tasks, detail="Use --task ID or --all")
    response = rpc("resume", **({"task_id": task} if task else {"all": True}))
    decided(response, as_json, lambda _: ui.done("Access resumed"))


@command
def unlock(
    duration: Annotated[str, typer.Option(metavar="TIME", help="For example 15m, at most 1h")],
    task: TaskOption = None,
    globally: Annotated[
        bool, typer.Option("--global", help="Every task and client, only with --full")
    ] = False,
    full: Annotated[
        bool, typer.Option("--full", help="Everything that your AWS role can do")
    ] = False,
    task_scope: Annotated[
        bool, typer.Option("--task-scope", help="Every permission of the task")
    ] = False,
    statement: Annotated[
        int | None, typer.Option(metavar="N", help="One permission of the task, from 1")
    ] = None,
    set_name: Annotated[
        str | None, typer.Option("--set", metavar="NAME", help="One named set of your rules")
    ] = None,
    resource: Annotated[
        str | None, typer.Option(metavar="URI", help="One S3 object or folder, with --read")
    ] = None,
    read: Annotated[bool, typer.Option("--read", help="Allow reads of --resource")] = False,
    as_json: JsonFlag = False,
):
    """Preapprove access for a limited time

    Only the terminal that runs narrowkey approve can accept this.
    """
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
    response = rpc(
        "unlock",
        duration=duration,
        **{k: v for k, v in options.items() if v is not None and v is not False},
    )
    decided(response, as_json, lambda _: ui.done(f"Access preapproved for {literal(duration)}"))


def apply_policy(text, as_json):
    """Apply directly from an interactive terminal. Otherwise ask the owner terminal."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        show(rpc("policy_apply", candidate=text))
        return
    if not ui.confirm("Apply this policy? New rules close tasks they no longer cover."):
        raise typer.Exit(1)
    response = transport.owner("policy_apply", candidate=text)
    present(response, as_json, lambda _: ui.done("Policy applied"))


@command
def policy(
    action: Annotated[str, typer.Argument(metavar="ACTION", help="show, edit, validate or apply")],
    file: Annotated[
        Path | None,
        typer.Argument(
            metavar="FILE", help="Policy to validate or apply", exists=True, dir_okay=False
        ),
    ] = None,
    as_json: JsonFlag = False,
):
    """Show or change your rules"""
    if action == "show" and not file:
        present(rpc("policy_show"), as_json, views.policy)
    elif action == "edit" and not file:
        text = click.edit(json.dumps(rpc("policy_show"), indent=2))
        if text:
            apply_policy(text, as_json)
    else:
        if not file or action not in ("validate", "apply"):
            raise Error("invalid_request", "Use show, edit, validate FILE or apply FILE")
        require(file.stat().st_size <= 65536)
        if action == "apply":
            apply_policy(file.read_text(), as_json)
        else:
            response = rpc("policy_validate", candidate=file.read_text())
            present(response, as_json, lambda _: ui.done("This policy is valid"))


# Tasks. An agent sends the first three, so their replies are always JSON.


def read_input(path):
    if path:
        with path.open("rb") as f:
            return parse(f.read(65537))
    return parse(sys.stdin.buffer.read(65537))


@command
def propose(json_file: JsonFile = None):
    """Start a task from JSON"""
    show(rpc("create_task", **read_input(json_file)))


@command
def request(
    json_file: JsonFile = None,
    task: TaskOption = None,
    full: Annotated[
        bool, typer.Option("--full", help="Use a full unlock instead of a scope")
    ] = False,
):
    """Ask for access in a task from JSON"""
    data = read_input(json_file)
    if task:
        require("task_id" not in data)
        data["task_id"] = task
    if full:
        require("mode" not in data)
        data["mode"] = "full"
    show(rpc("request_access", **data))


@app.command(
    name="exec",
    cls=StrictCommand,
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
    epilog="-- COMMAND",
)
def execute(ctx: typer.Context, grant: Annotated[str, typer.Option(metavar="ID", help="Grant ID")]):
    """Run a command with a grant"""
    try:
        raise typer.Exit(client.execute(grant, ctx.args))
    except (Error, OSError) as exc:
        show(reply(exc))


@command
def grants(
    task: Annotated[str, typer.Option(metavar="ID", help="Task ID")], as_json: JsonFlag = False
):
    """List the active grants of a task"""
    present(rpc("list_grants", task_id=task), as_json, views.grants)


@command
def audit(task_id: TaskArgument, as_json: JsonFlag = False):
    """Show the history of a task"""
    present(rpc("audit", task_id=task_id), as_json, views.audit)


@command
def close(task_id: TaskArgument, as_json: JsonFlag = False):
    """End a task"""
    present(rpc("close", task_id=task_id), as_json, views.stopped("Task closed"))


# Maintain


@app.command(cls=StrictCommand)
def login():
    """Sign in to AWS again"""
    friendly(setup.login)


@command
def logout(as_json: JsonFlag = False):
    """Sign out of Narrowkey

    This leaves cached AWS credentials in place.
    """
    result = rpc("logout")
    present(result, as_json, views.stopped("Signed out of Narrowkey"))
    if "error" not in result:
        ui.warn("Cached AWS credentials stay in place.", err=True)


@command
def catalog(
    action: Annotated[str, typer.Argument(metavar="refresh", help="Download the list again")],
    as_json: JsonFlag = False,
):
    """Update the AWS action list"""
    require(action == "refresh", detail="Use narrowkey catalog refresh")
    decided(rpc("refresh"), as_json, lambda _: ui.done("AWS action list updated"))


@app.command(cls=StrictCommand)
def version():
    """Show the installed version"""
    typer.echo(__version__)


@app.command(cls=StrictCommand)
def uninstall():
    """Undo setup

    This removes managed MCP entries and skills and restores a moved AWS profile.
    """
    friendly(setup.uninstall)


# Hidden: other programs run these, and run only explains where it went.


@app.command(
    hidden=True, context_settings={"ignore_unknown_options": True, "allow_extra_args": True}
)
def run():
    """The Docker launcher is available in the separate v0.1 release."""
    typer.echo("For the Docker launcher, pin narrowkey==0.1.*. For local use, run narrowkey setup.")
    raise typer.Exit(2)


@app.command(cls=StrictCommand, hidden=True)
def serve():
    """Start the broker in the foreground. Restart signs out."""
    try:
        transport.serve()
    except (Error, OSError) as exc:
        message = REASONS.get(str(exc), str(exc))
        typer.echo(f"Narrowkey could not start: {message}", err=True)
        raise typer.Exit(1) from None


@partial(command, hidden=True)
def mcp(
    client_name: Annotated[
        str | None, typer.Option("--client", metavar="NAME", help="Connected agent")
    ] = None,
):
    """Start the credential-free MCP stdio adapter."""
    client.mcp_server(client_name).run()
