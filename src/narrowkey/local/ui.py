"""Terminal controls for interactive commands. Machine-facing commands stay separate."""

import shutil

import typer


def title(text):
    typer.secho("\n" + text, bold=True)


def row(label, value):
    typer.echo(typer.style(f"  {label:<18}", dim=True) + str(value))


def done(text):
    typer.echo(typer.style("  ✓ ", fg="green") + text)


def choose(title_text, choices, *, multiple=False, selected=()):
    """Use arrow keys in a terminal. Keep the selected answer in the transcript."""
    title(title_text)
    picks: set[int] = set(selected)
    index = 0
    width, lines = shutil.get_terminal_size()
    height = min(len(choices), max(2, min(8, lines - 4)))
    typer.secho(
        "  ↑↓ Move   " + ("Space Select   " if multiple else "") + "Enter Confirm", dim=True
    )
    try:
        typer.echo("\033[?25l", nl=False, color=True)
        while True:
            first = max(0, index - height + 1)
            for i in range(first, first + height):
                mark = "> " if i == index else "  "
                if multiple:
                    mark += "[x] " if i in picks else "[ ] "
                line = "  " + mark + choices[i]
                if len(line) >= width:
                    line = line[: max(1, width - 2)] + "…"
                typer.secho(line, bold=i == index, fg="cyan" if i == index else None)
            key = typer.getchar()
            typer.echo(f"\033[{height}A\033[J", nl=False, color=True)
            if key in ("\x1b[A", "\x1bOA", "k"):
                index = (index - 1) % len(choices)
            elif key in ("\x1b[B", "\x1bOB", "j"):
                index = (index + 1) % len(choices)
            elif key == " " and multiple:
                picks.symmetric_difference_update({index})
            elif key in ("\r", "\n"):
                break
            elif key in ("\x1b", "\x03"):
                raise typer.Abort()
    finally:
        typer.echo("\033[?25h", nl=False, color=True)
    typer.echo("\033[1A\033[J", nl=False, color=True)
    if multiple:
        done(", ".join(choices[i] for i in sorted(picks)) or "Skipped")
        return sorted(picks)
    done(choices[index])
    return index
