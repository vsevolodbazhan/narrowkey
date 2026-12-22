"""Terminal controls for interactive commands. Machine-facing commands stay separate.

Every screen goes through this module, so spacing, colour and wrapping stay the same.
Text is printed as it is: Rich markup, highlighting and emoji codes are off, because an
agent writes some of the text that the owner reads before a decision.
"""

import errno
import os
import re
import select
import shutil
import subprocess  # nosec B404
import sys
import termios
import textwrap
import time
import tty
from collections import deque
from collections.abc import Callable, Generator
from contextlib import contextmanager

import typer
from rich.box import SIMPLE_HEAD
from rich.console import Console, Group
from rich.live import Live
from rich.measure import Measurement
from rich.padding import Padding
from rich.spinner import Spinner
from rich.table import Table
from rich.text import Text

KEY = re.compile(r"\x1b\[[0-9;]*[A-Za-z~]|\x1bO[A-Za-z]|\x1b|.", re.S)


@contextmanager
def keypresses(fresh=False) -> Generator[Callable[..., str]]:
    """Yield a function that reads one key, or returns "" after a timeout.

    Echo stays off for the whole menu so fast keys never print. Keys typed before the menu
    count, unless it is fresh: nobody can approve a request before it is on the screen.
    """
    if not sys.stdin.isatty():
        yield lambda timeout=None: typer.getchar()
        return
    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    waiting: deque[str] = deque()

    def read(timeout=None):
        if not waiting:
            if not select.select([fd], [], [], timeout)[0]:
                return ""
            data = os.read(fd, 64)
            if not data:
                raise typer.Abort()
            waiting.extend(KEY.findall(data.decode(errors="ignore")))
        return waiting.popleft() if waiting else ""

    try:
        tty.setcbreak(fd, termios.TCSANOW)
        if fresh:
            termios.tcflush(fd, termios.TCIFLUSH)
        yield read
    finally:
        termios.tcsetattr(fd, termios.TCSANOW, saved)


@contextmanager
def silent():
    """Keep typed keys off a line that is being redrawn. Ctrl-C still works."""
    if not sys.stdin.isatty():
        yield
        return
    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    mode = saved.copy()
    mode[3] &= ~termios.ECHO
    try:
        termios.tcsetattr(fd, termios.TCSANOW, mode)
        yield
    finally:
        termios.tcsetattr(fd, termios.TCSANOW, saved)


def indented_command(command, *, prompts):
    """Answer known prompts once and relay the interactive session with a two-column margin."""
    page.blank = False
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


# Printing


class Page:
    """What this process printed: the lines so far, and whether the last one is blank."""

    def __init__(self):
        self.lines = 0
        self.blank = False


page = Page()
OK, WARN, BAD = "✓", "!", "✗"
CURSOR = "\u203a"
STYLES = {OK: "green", WARN: "yellow", BAD: "red"}
LABEL = 16  # labels on one screen line up, whichever function prints them
# Rich pads each line to the widest one. Copied text should not carry that padding.
PADDING = re.compile(r" +((?:\x1b\[0m)?\n)")


def console(err=False):
    return Console(stderr=err, markup=False, highlight=False, emoji=False)


def write(renderable, *, err=False, indent=2):
    screen = console(err)
    with screen.capture() as captured:
        screen.print(Padding(renderable, (0, 0, 0, indent)))
    text = PADDING.sub(r"\1", captured.get())
    typer.echo(text, nl=False, err=err, color=True)
    page.lines += text.count("\n")
    page.blank = False


def gap():
    """Separate two blocks with one blank line, never two."""
    if not page.blank:
        typer.echo()
        page.lines += 1
        page.blank = True


def say(text, style="", *, err=False):
    # Leading spaces are an extra indent for every wrapped line.
    body = text.lstrip(" ")
    write(Text(body, style), err=err, indent=2 + len(text) - len(body))


def command(text):
    """Text to copy stays on one line, whatever the width."""
    typer.echo(f"  {text}")
    page.lines += 1 + (len(text) + 2) // console().width
    page.blank = False


def title(text, *, after=True):
    gap()
    say(text, "bold")
    if after:
        gap()


def commands(rows):
    """Help rows of (name, description)."""
    width = max(LABEL, *(len(name) + 3 for name, _ in rows))
    table = grid(width)
    for name, text in rows:
        table.add_row(Text(name, "cyan"), Text(text))
    write(table)


def grid(*widths):
    """Columns without borders. The last one wraps and never drops a character."""
    table = Table.grid()
    for width in widths:
        table.add_column(min_width=width, no_wrap=True)
    table.add_column(overflow="fold")
    return table


class Items:
    """A list of names that wraps between names, not inside them."""

    def __init__(self, names):
        self.names = names

    def __rich_console__(self, _, options):
        lines = [""]
        for i, name in enumerate(self.names):
            item = name + ("," if i < len(self.names) - 1 else "")
            if lines[-1] and len(lines[-1]) + 1 + len(item) > options.max_width:
                lines.append(item)
            else:
                lines[-1] = f"{lines[-1]} {item}".lstrip()
        yield Text("\n".join(lines), overflow="fold")

    def __rich_measure__(self, console, options):
        return Measurement.get(console, options, Text(", ".join(self.names)))


def cell(value):
    return Items(value) if isinstance(value, list) else Text(value)


def facts(rows):
    """Rows of (label, value). A list value wraps between its items."""
    table = grid(max([LABEL, *(len(label) + 2 for label, _ in rows)]))
    for label, value in rows:
        table.add_row(Text(label, "dim"), cell(value))
    write(table)


def report(rows):
    """Rows of (mark, label, value). The mark alone carries the colour."""
    table = grid(2, max([LABEL, *(len(label) + 2 for _, label, _ in rows)]))
    for mark, label, value in rows:
        table.add_row(Text(mark, STYLES[mark]), Text(label), cell(value))
    write(table)


def table(headers, rows):
    """A dim header, one rule and plain rows. Long cells wrap and never lose a character.

    A list cell puts each part on its own line.
    """
    result = Table(
        box=SIMPLE_HEAD, show_edge=False, pad_edge=False, padding=(0, 2, 0, 0), border_style="dim"
    )
    lines = [["\n".join(c) if isinstance(c, list) else c for c in row] for row in rows]
    for i, header in enumerate(headers):
        width = max((len(line) for row in lines for line in row[i].split("\n")), default=0)
        result.add_column(
            Text(header, "dim"), no_wrap=width <= 32 and i < len(headers) - 2, overflow="fold"
        )
    for row in lines:
        result.add_row(*(Text(text) for text in row))
    write(result)


def note(mark, text, *, err=False, style=""):
    """One sentence behind a mark. Wrapped lines stay behind the mark."""
    row = grid(2)
    row.add_row(Text(mark, f"bold {STYLES[mark]}"), Text(text, style))
    write(row, err=err)


def entry(mark, word, text, source=""):
    """One line of a log: when, what happened, to what and who asked."""
    row = grid(2, 7, 10)
    line = Text(text)
    line.append(f"  {source}", "dim")
    row.add_row(Text(mark, STYLES[mark]), Text(time.strftime("%H:%M"), "dim"), Text(word), line)
    write(row)


def done(text):
    note(OK, text)


def warn(text, *, err=False):
    note(WARN, text, err=err, style="yellow")


def error(text):
    note(BAD, text, err=True, style="red")


@contextmanager
def working(text):
    """Show that a slow step is running. The caller prints its result."""
    screen = console()
    if not screen.is_terminal:
        say(f"{text}…")
        yield
        return
    line = Padding(Spinner("dots", Text(text), style="cyan"), (0 if page.blank else 1, 0, 0, 2))
    with silent(), Live(line, console=screen, transient=True, refresh_per_second=12):
        yield


@contextmanager
def folding():
    """Remove what the block printed, if all of it is still on the screen."""
    lines, blank, size = page.lines, page.blank, console().size
    yield
    screen = console()
    count = page.lines - lines
    if screen.is_terminal and screen.size == size and 0 < count < size.height:
        typer.echo(f"\x1b[{count}A\x1b[J", nl=False, color=True)
        page.lines, page.blank = lines, blank


# Questions

YES = {"y", "yes", "н", "да"}  # н and т are y and n on a Russian keyboard layout
NO = {"n", "no", "т", "нет"}


def ask(question, *, default: str | None = "", show_default=False, suffix=" "):
    """Wrap a long question inside the margin and read the answer on its last line."""
    width = max(20, shutil.get_terminal_size().columns - 2)
    *first, last = textwrap.wrap(question, width) or [""]
    for line in first:
        say(line)
    answer = typer.prompt(
        f"  {last}", default=default, show_default=show_default, prompt_suffix=suffix
    )
    page.lines += 1
    page.blank = False
    return answer.strip()


def confirm(question, default=False):
    hint = "[Y/n]" if default else "[y/N]"
    while True:
        answer = ask(f"{question} {hint}").lower()
        if not answer:
            return default
        if answer in YES:
            return True
        if answer in NO:
            return False
        warn("Type y or n.")


def choose(question, choices, *, label, multiple=False, selected=()):
    """Ask with a menu. The transcript keeps only the answer, next to its label."""
    index, picks = menu(
        [(choice, "") for choice in choices], heading=question, multiple=multiple, selected=selected
    )
    answer = [choices[i] for i in sorted(picks)] or ["None"] if multiple else choices[index]
    report([(OK, label, answer)])
    return sorted(picks) if multiple else index


def menu(rows, *, heading="", multiple=False, selected=(), start=0, fresh=False, until=None):
    """Move with the arrow keys over (label, value) rows and leave nothing behind.

    Return (index, picks). The index is None if the time in until passes first.
    """
    index: int = start
    picks: set[int] = set(selected)
    screen = console()
    height = min(len(rows), max(3, screen.height - 6))
    width = max(LABEL if any(value for _, value in rows) else 0, *(len(row[0]) for row in rows))

    def view():
        table = grid(2, *([4] if multiple else []), *([width] if any(v for _, v in rows) else []))
        first = max(0, index - height + 1)
        for i in range(first, first + height):
            label, value = rows[i]
            on = i == index
            cells = [Text(CURSOR if on else "", "cyan")]
            if multiple:
                cells.append(Text("[x]" if i in picks else "[ ]", "cyan" if on else ""))
            cells.append(Text(label, "bold cyan" if on else ""))
            if value:
                cells.append(cell(value))
            table.add_row(*cells)
        keys = Text("↑↓ Move   " + ("Space Select   Enter Confirm" if multiple else "Enter Select"))
        keys.stylize("dim")
        if until is not None:
            left = max(0, int(until - time.time()))
            keys.append(f"   {left // 60}:{left % 60:02} left", "yellow" if left < 30 else "dim")
        parts = [table, Text(), keys]
        if heading:
            parts = [Text(heading, "bold"), *parts]
        return Padding(Group(*parts), (0 if page.blank else 1, 0, 0, 2))

    with (
        keypresses(fresh) as press,
        Live(view(), console=screen, auto_refresh=False, transient=True) as live,
    ):
        while True:
            live.update(view(), refresh=True)
            if until is not None and time.time() >= until:
                return None, picks
            key = press(None if until is None else 0.5)
            if key in ("\x1b[A", "\x1bOA", "k"):
                index = (index - 1) % len(rows)
            elif key in ("\x1b[B", "\x1bOB", "j"):
                index = (index + 1) % len(rows)
            elif key == " " and multiple:
                picks.symmetric_difference_update({index})
            elif key in ("\r", "\n"):
                return index, picks
            elif key in ("\x1b", "\x03"):
                raise typer.Abort()
