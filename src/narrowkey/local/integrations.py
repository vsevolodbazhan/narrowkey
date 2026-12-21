"""Opt-in local integrations. Track only files created or sections inserted by setup."""

import asyncio
import hashlib
import json
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path

import typer

from . import ui
from .client import mcp_server
from .schema import Error, dumps, require, unique
from .transport import STATE, rpc

TARGETS = {
    "codex": (".agents/skills", ".codex/config.toml", "mcp_servers"),
    "claude": (".claude/skills", ".claude.json", "mcpServers"),
    "gemini": (".gemini/skills", ".gemini/settings.json", "mcpServers"),
    "opencode": (".config/opencode/skills", ".config/opencode/opencode.json", "mcp"),
}
SKILL = Path(__file__).with_name("SKILL.md")


def write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(raw)
    temp = Path(f.name)
    try:
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def config(data, target):
    section = TARGETS[target][2]
    cmd = [sys.executable, "-I", "-m", "narrowkey", "mcp"]
    if target == "codex":
        current = tomllib.loads(data.decode())
        if "narrowkey" in current.get(section, {}):
            return None
        addition = (
            "\n[mcp_servers.narrowkey]\ncommand = "
            + json.dumps(cmd[0])
            + "\nargs = "
            + json.dumps(cmd[1:])
            + "\n"
        ).encode()
        tomllib.loads((data + addition).decode())
        return data + addition
    obj = json.loads(data or b"{}", object_pairs_hook=unique)
    require(isinstance(obj, dict))
    servers = obj.setdefault(section, {})
    require(isinstance(servers, dict))
    if "narrowkey" in servers:
        return None
    servers["narrowkey"] = (
        {"type": "local", "command": cmd}
        if target == "opencode"
        else {"command": cmd[0], "args": cmd[1:]}
    )
    return (json.dumps(obj, indent=2) + "\n").encode()


def check():
    names = sorted(t.name for t in asyncio.run(mcp_server().list_tools()))
    require(len(names) == 6, "tool_discovery_failed")
    # This input fails validation before any request ID, owner prompt or AWS call.
    denied = rpc("request_access", task_id="!setup-probe")
    require("error" in denied, "unexpected_probe_result")
    return names


def install(name, *, confirm=True):
    folder, settings, _ = TARGETS[name]
    root = Path.home()
    skill = root / folder / "narrowkey/SKILL.md"
    path = root / settings
    require(not path.is_symlink() and not skill.is_symlink())
    before = path.read_bytes() if path.exists() else None
    after = config(before or b"", name)
    if after is None and skill.exists():
        print(name, "already configured. Keeping both files.")
        return
    changes = {}
    if after is not None:
        changes[path] = (before, after)
    if not skill.exists():
        changes[skill] = (None, SKILL.read_bytes())
    if confirm and not typer.confirm(f"  Configure {name}?", default=False):
        return
    manifest = STATE / f"managed-{name}.json"
    tracked = json.loads(manifest.read_bytes()) if manifest.exists() else {}
    written = []
    try:
        for dest, (original, updated) in changes.items():
            require((dest.read_bytes() if dest.exists() else None) == original, "file_changed")
            write(dest, updated)
            written.append(dest)
            tracked[str(dest.relative_to(root))] = hashlib.sha256(updated).hexdigest()
        check()
        write(manifest, dumps(tracked).encode())
    except BaseException:
        for dest in written:
            original, updated = changes[dest]
            if dest.read_bytes() == updated:
                if original is None:
                    dest.unlink()
                else:
                    write(dest, original)
        raise
    ui.done(f"{LABELS[name]} connected. Restart {LABELS[name]} to load the changes.")


LABELS = {
    "codex": "Codex",
    "claude": "Claude Code",
    "opencode": "OpenCode",
    "gemini": "Gemini CLI",
    "claude-desktop": "Claude Desktop (manual)",
    "t3": "T3 Code (manual)",
    "other": "Other MCP client (manual)",
}


def integrations(agent):
    if agent == "t3-code":
        agent = "t3"
    require(not agent or agent in LABELS, "unknown_agent")
    if agent:
        selected = [agent]
    else:
        found = [n for n in TARGETS if shutil.which(n) or (Path.home() / TARGETS[n][1]).is_file()]
        choices = [*found, "claude-desktop", "t3", "other"]
        indexes = ui.choose("Agent integrations", [LABELS[n] for n in choices], multiple=True)
        selected = [choices[i] for i in indexes]
    if any(n in selected for n in ("claude-desktop", "t3", "other")):
        ui.row("MCP command", sys.executable)
        ui.row("Arguments", "-I -m narrowkey mcp")
        typer.echo("  Register this command once in the host's MCP settings.")
    pending = []
    for name in selected:
        if name not in TARGETS:
            continue
        folder, settings, _ = TARGETS[name]
        try:
            path = Path.home() / settings
            server = config(path.read_bytes() if path.exists() else b"", name) is not None
            skill = not (Path.home() / folder / "narrowkey/SKILL.md").exists()
            if not server and not skill:
                ui.done(LABELS[name] + " already configured")
                continue
            if server:
                ui.row(LABELS[name] + " MCP", "~/" + settings)
            if skill:
                ui.row(LABELS[name] + " skill", "~/" + folder + "/narrowkey/SKILL.md")
            pending.append(name)
        except Error, ValueError, OSError, TypeError:
            typer.echo(f"  Skipped {LABELS[name]}. Check its configuration.")
    if not pending or not typer.confirm("  Configure selected agents?", default=True):
        return
    for name in pending:
        try:
            install(name, confirm=False)
        except Error, ValueError, OSError, TypeError:
            typer.echo(f"  Could not configure {LABELS[name]}. Check its settings.")


def remove():
    for name, (folder, settings, section) in TARGETS.items():
        manifest = STATE / f"managed-{name}.json"
        if not manifest.is_file():
            continue
        tracked = json.loads(manifest.read_bytes())
        for relative in (folder + "/narrowkey/SKILL.md", settings):
            path = Path.home() / relative
            if relative not in tracked or not path.is_file() or path.is_symlink():
                continue
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != tracked[relative]:
                print("Keeping modified file", path)
                continue
            if relative != settings:
                path.unlink()
            elif name == "codex":
                write(path, raw.rsplit(b"\n[mcp_servers.narrowkey]\n", 1)[0])
            else:
                obj = json.loads(raw)
                obj[section].pop("narrowkey")
                write(path, (json.dumps(obj, indent=2) + "\n").encode())
        manifest.unlink()
