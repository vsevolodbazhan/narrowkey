"""Terminal controls for interactive commands. Machine-facing commands stay separate."""

import errno
import os
import re
import select
import shutil
import subprocess  # nosec B404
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


def indented_command(command, *, prompts):
    """Answer known prompts once and relay the interactive session with a two-column margin."""
    width, height = shutil.get_terminal_size()
    master, slave = os.openpty()
    with os.fdopen(master, "rb", buffering=0) as output, os.fdopen(slave, "wb") as terminal:
        tty.setraw(slave)
        termios.tcsetwinsize(slave, (height, max(1, width - 2)))
        with subprocess.Popen(  # noqa: S603  # nosec B603
            command, stdin=slave, stdout=slave, stderr=slave
        ) as process:
            terminal.close()
            keyboard = sys.stdin.fileno() if sys.stdin.isatty() else None
            saved = termios.tcgetattr(keyboard) if keyboard is not None else None
            try:
                if keyboard is not None and saved is not None:
                    mode = saved.copy()
                    tty.cfmakecbreak(mode)
                    # AWS menus bind Enter to CR. Cbreak alone translates it to LF.
                    mode[0] &= ~termios.ICRNL
                    termios.tcsetattr(keyboard, termios.TCSANOW, mode)
                relay(output.fileno(), keyboard, dict(prompts))
            except KeyboardInterrupt:
                # The foreground AWS process also received SIGINT. Render its cleanup.
                relay(output.fileno(), None, {})
                raise
            finally:
                if keyboard is not None and saved is not None:
                    termios.tcsetattr(keyboard, termios.TCSANOW, saved)
                sys.stdout.buffer.write(b"\r")
                sys.stdout.buffer.flush()
            return process.wait()


# AWS CLI's prompt_toolkit turns bracketed paste on and off around each prompt.
# Suppress the whole interaction, including cursor moves and the echoed answer.
PROMPT_START = b"\x1b[?2004h"
PROMPT_END = b"\x1b[?2004l"
CONTROL = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]")


class PromptFilter:
    def __init__(self, master, prompts):
        self.master = master
        self.prompts = prompts
        self.buffer = b""
        self.history = b""
        self.hidden = False

    def fallback(self):
        """Show an incomplete or unfamiliar interaction and return control to the user."""
        pending, self.buffer = self.buffer, b""
        self.hidden = False
        self.prompts.clear()
        return pending

    def feed(self, chunk):
        visible = bytearray()
        for index, byte in enumerate(chunk):
            if self.hidden:
                self.buffer += bytes([byte])
                if self.buffer.endswith(PROMPT_END):
                    self.hidden = False
                    self.buffer = b""
                elif self.buffer.endswith(PROMPT_START) or len(self.buffer) > 8192:
                    visible.extend(self.fallback())
                continue
            if not self.prompts:
                visible.extend(chunk[index:])
                break

            # Terminal escape sequences and prompt labels can span multiple reads.
            self.buffer += bytes([byte])
            if len(self.buffer) > 1024 or self.buffer.endswith(b"\x1b[6n"):
                visible.extend(self.fallback())
                continue
            framed = self.buffer.startswith(PROMPT_START)
            if framed:
                label = CONTROL.sub(b"", self.buffer)
                if re.search(rb"\x1b(?:\[[0-9;?]*)?$", label):
                    continue
            elif PROMPT_START.startswith(self.buffer):
                continue
            else:
                label = self.buffer

            if label in self.prompts:
                answer = self.prompts.pop(label)(self.history)
                self.history = b""
                if answer is not None:
                    os.write(self.master, answer.encode() + b"\r")
                    self.hidden = framed
                    if not framed:
                        self.buffer = b""
                    continue
            elif any(prompt.startswith(label) for prompt in self.prompts):
                continue
            visible.extend(self.buffer)
            self.history = (self.history + self.buffer)[-8192:]
            self.buffer = b""
        return bytes(visible)


def relay(master, keyboard, prompts):
    stream = sys.stdout.buffer
    if prompts:
        stream.write(b"  ")
    output = PromptFilter(master, prompts)
    inputs = [master] if keyboard is None else [master, keyboard]
    while True:
        waiting = bool(output.buffer)
        ready, _, _ = select.select(inputs, [], [], 0.5 if waiting else None)
        if not ready:
            stream.write(output.fallback())
            stream.flush()
            continue
        if master in ready:
            try:
                chunk = os.read(master, 4096)
            except OSError as exc:
                if exc.errno == errno.EIO:  # Linux signals PTY EOF this way.
                    chunk = b""
                else:
                    raise
            if not chunk:
                stream.write(output.fallback())
                stream.flush()
                return
            chunk = output.feed(chunk)
            stream.write(chunk.replace(b"\r", b"\r  ").replace(b"\n", b"\n  "))
            stream.flush()
        if keyboard in ready:
            data = os.read(keyboard, 4096)
            if not data:
                inputs.remove(keyboard)
            else:
                os.write(master, data)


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
