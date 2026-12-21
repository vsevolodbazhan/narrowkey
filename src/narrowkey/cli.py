import sys
from pathlib import Path
from typing import Annotated

import typer

from narrowkey import __version__, broker
from narrowkey.adapters import approve, review_model, sync_events
from narrowkey.aws import now
from narrowkey.login import restricted_login
from narrowkey.policy import Policy, Task
from narrowkey.sandbox import run_agent
from narrowkey.server import server
from narrowkey.store import Store

app = typer.Typer(no_args_is_help=True, pretty_exceptions_show_locals=False)
Home = Annotated[Path, typer.Option(help="Trusted directory containing policy.json and state.")]
DEFAULT = Path.home() / ".narrowkey"


def policy(home: Path) -> Policy:
    return Policy.model_validate_json((home / "policy.json").read_bytes())


@app.callback()
def main() -> None:
    """Task-scoped, short-lived AWS credentials for AI agents."""


@app.command()
def version() -> None:
    """Print the Narrowkey version."""
    typer.echo(__version__)


@app.command()
def register(task_file: Path, home: Home = DEFAULT) -> None:
    """Register an immutable task from trusted JSON."""
    task = Task.model_validate_json(task_file.read_bytes())
    broker.register(Store(home), task, policy(home))
    typer.echo(task.id)


@app.command()
def close(task_id: str, home: Home = DEFAULT) -> None:
    """Permanently stop issuance for a task."""
    Store(home).close(task_id)


@app.command()
def audit(task_id: str, home: Home = DEFAULT, reconcile: bool = False) -> None:
    """Show attempts as JSON lines. Optionally resolve unknown results from CloudTrail."""
    store = Store(home)
    task, region = store.task(task_id)
    if reconcile:
        current = policy(home)
        if not current.can_reconcile:
            raise typer.BadParameter(
                "CloudTrail is disabled. Set trail_profile and omit any false "
                "sts_management_events flag, or run audit without --reconcile.",
                param_hint="--reconcile",
            )
        sync_events(store, task, region, current, now)
    for attempt in store.history(task, now()):
        typer.echo(attempt.model_dump_json())


@app.command()
def serve(task_id: str, agent: str, home: Home = DEFAULT) -> None:
    """Serve a single task on a private, trusted harness's MCP stdio channel."""
    store = Store(home)
    bound = broker.Broker(
        store,
        task_id,
        agent,
        lambda: policy(home),
        lambda local: restricted_login(home / "policy.json", local),
        reviewer=lambda review: review_model(review, policy(home).reviewer_model),
        ask=approve,
        recover=lambda task, region: sync_events(store, task, region, policy(home), now),
    )
    server(bound).run()


@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def run(ctx: typer.Context, task_id: str, agent: str, image: str, home: Home = DEFAULT) -> None:
    """Run an isolated MCP client. Supply IMAGE -- COMMAND [ARGS...]."""
    store = Store(home)
    task, _ = store.task(task_id)
    if task.agent != agent or not ctx.args:
        raise typer.BadParameter("expected registered agent and a command after --")
    with store.transaction() as db:
        store.active(db, task, now())
    serve_args = [
        sys.executable,
        "-I",
        "-m",
        "narrowkey",
        "serve",
        task_id,
        agent,
        "--home",
        str(home),
    ]
    raise typer.Exit(run_agent(image, ctx.args, serve_args))
