"""Terminal controls for interactive commands. Machine-facing commands stay separate."""

import os
import re
import shutil
import sys
import termios
import tty
from collections.abc import Generator, Iterator
from contextlib import contextmanager

import typer

KEY = re.compile(r"\x1b\[[0-9;]*[A-Za-z~]|\x1bO[A-Za-z]|\x1b|.", re.S)


@contextmanager
def keypresses() -> Generator[Iterator[str]]:
    """Read one key at a time. Keep echo off for the whole menu so fast keys never print."""
    if not sys.stdin.isatty():
        yield iter(typer.getchar, None)
        return
    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)

    def read():
        while True:
            yield from KEY.findall(os.read(fd, 64).decode(errors="ignore"))

    try:
        tty.setcbreak(fd, termios.TCSANOW)  # keep keys typed before the menu appeared
        yield read()
    finally:
        termios.tcsetattr(fd, termios.TCSANOW, saved)


def title(text):
    typer.secho("\n" + text, bold=True)


def row(label, value, width=18):
    typer.echo(typer.style(f"  {label:<{width}}", dim=True) + str(value))


YES = {"y", "yes", "н", "да"}  # н and т are y and n on a Russian keyboard layout
NO = {"n", "no", "т", "нет"}


def warn(text):
    typer.echo(typer.style("  ! ", fg="yellow", bold=True) + typer.style(text, fg="yellow"))


def error(text):
    typer.echo(typer.style("  ✗ ", fg="red", bold=True) + typer.style(text, fg="red"), err=True)


def confirm(question, default=False):
    hint = "[Y/n]" if default else "[y/N]"
    while True:
        answer = typer.prompt(
            f"  {question} {hint}", default="", show_default=False, prompt_suffix=" "
        )
        answer = answer.strip().lower()
        if not answer:
            return default
        if answer in YES:
            return True
        if answer in NO:
            return False
        warn("Type y or n.")


def erase(lines):
    if sys.stdout.isatty():
        typer.echo(f"\033[{lines}A\033[J", nl=False, color=True)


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
        with keypresses() as keys:
            index, picks = navigate(keys, choices, index, picks, multiple, height, width)
    finally:
        typer.echo("\033[?25h", nl=False, color=True)
    typer.echo("\033[1A\033[J", nl=False, color=True)
    if multiple:
        done(", ".join(choices[i] for i in sorted(picks)) or "Skipped")
        return sorted(picks)
    done(choices[index])
    return index


def navigate(keys, choices, index, picks, multiple, height, width):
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
        key = next(keys)
        typer.echo(f"\033[{height}A\033[J", nl=False, color=True)
        if key in ("\x1b[A", "\x1bOA", "k"):
            index = (index - 1) % len(choices)
        elif key in ("\x1b[B", "\x1bOB", "j"):
            index = (index + 1) % len(choices)
        elif key == " " and multiple:
            picks.symmetric_difference_update({index})
        elif key in ("\r", "\n"):
            return index, picks
        elif key in ("\x1b", "\x03"):
            raise typer.Abort()
