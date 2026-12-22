import sys
from pathlib import Path
from typing import Annotated

import typer

from narrowkey import __version__, broker
from narrowkey.adapters import approve, review_model
from narrowkey.aws import now
from narrowkey.login import restricted_login
from narrowkey.policy import Policy, Task
from narrowkey.sandbox import run_agent, s3_hosts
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
def audit(task_id: str, home: Home = DEFAULT) -> None:
    """Show grant attempts, then refused requests, as JSON lines."""
    store = Store(home)
    task, _ = store.task(task_id)
    for attempt in store.history(task, now()):
        typer.echo(attempt.model_dump_json())
    for denial in store.denials(task):
        typer.echo(denial.model_dump_json(exclude_none=True))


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
    )
    server(bound).run()


@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def run(
    ctx: typer.Context,
    task_id: str,
    agent: str,
    image: str,
    home: Home = DEFAULT,
    allow_host: Annotated[
        list[str] | None,
        typer.Option(help="Host the agent may reach over HTTPS through the proxy. Repeatable."),
    ] = None,
    pass_env: Annotated[
        list[str] | None,
        typer.Option(help="Host environment variable to pass into the sandbox. Repeatable."),
    ] = None,
    proxy_image: Annotated[
        str | None, typer.Option(help="Local image with python3 for the proxy. Defaults to IMAGE.")
    ] = None,
) -> None:
    """Run an isolated MCP client. Supply IMAGE -- COMMAND [ARGS...]."""
    store = Store(home)
    task, region = store.task(task_id)
    if task.agent != agent or not ctx.args:
        raise typer.BadParameter("expected registered agent and a command after --")
    with store.transaction() as db:
        store.active(db, task, now())
    serve_args = [
        sys.executable,
        "-I",
        "-m",
        "narrowkey.legacy",
        "serve",
        task_id,
        agent,
        "--home",
        str(home),
    ]
    hosts = (*s3_hosts(task, region), *(allow_host or ()))
    raise typer.Exit(run_agent(image, ctx.args, serve_args, hosts, pass_env or (), proxy_image))


if __name__ == "__main__":
    app()
