import typer

from narrowkey import __version__

app = typer.Typer(no_args_is_help=True)


@app.callback()
def main() -> None:
    """Task-scoped, short-lived AWS credentials for AI agents."""


@app.command()
def version() -> None:
    """Print the Narrowkey version."""
    typer.echo(__version__)
