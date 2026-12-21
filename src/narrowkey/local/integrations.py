"""Opt-in local integrations. Track only files created or sections inserted by setup."""

import asyncio
import hashlib
import json
import re
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path

from .client import mcp_server
from .schema import dumps, require, unique
from .transport import STATE, rpc

# Client ID: skill folder, settings file, MCP section, executable.
TARGETS = {
    "codex": (".agents/skills", ".codex/config.toml", "mcp_servers", "codex"),
    "claude-code": (".claude/skills", ".claude.json", "mcpServers", "claude"),
    "gemini": (".gemini/skills", ".gemini/settings.json", "mcpServers", "gemini"),
    "opencode": (".config/opencode/skills", ".config/opencode/opencode.json", "mcp", "opencode"),
}
MANUAL = {
    "t3-code": ("/Applications/T3 Code.app", "/Applications/T3 Code (Nightly).app"),
    "claude-desktop": ("/Applications/Claude.app",),
}
LABELS = {
    "codex": "Codex",
    "claude-code": "Claude Code",
    "gemini": "Gemini CLI",
    "opencode": "OpenCode",
    "t3-code": "T3 Code",
    "claude-desktop": "Claude Desktop",
}
ALIASES = {"claude": "claude-code", "t3": "t3-code", "gemini-cli": "gemini"}
SKILL = Path(__file__).with_name("SKILL.md")


def label(name):
    return LABELS.get(name, name) + (" (manual)" if name in MANUAL else "")


def short(path):
    try:
        return "~/" + str(Path(path).relative_to(Path.home()))
    except ValueError:
        return str(path)


def server(name):
    return [sys.executable, "-I", "-m", "narrowkey", "mcp", "--client", name]


def manual_command(name):
    script = Path(sys.executable).with_name("narrowkey")
    on_path = shutil.which("narrowkey")
    if on_path and script.exists() and Path(on_path).resolve() == script.resolve():
        return f"narrowkey mcp --client {name}"
    if script.exists():
        return f"{script} mcp --client {name}"
    return " ".join([*server(name)])


def installed(name):
    if name in MANUAL:
        return any(Path(p).exists() for p in MANUAL[name])
    _, settings, _, binary = TARGETS[name]
    return bool(shutil.which(binary)) or (Path.home() / settings).is_file()


def write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(raw)
    temp = Path(f.name)
    try:
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


CODEX_BLOCK = re.compile(rb"\n?\[mcp_servers\.narrowkey\]\n(?:(?!\[)[^\n]*\n?)*")


def config(data, name, replace=False):
    """Return the new settings bytes, or None if the entry is already current or not ours."""
    section = TARGETS[name][2]
    cmd = server(name)
    if name == "codex":
        current = tomllib.loads(data.decode()).get(section, {}).get("narrowkey")
        if current == {"command": cmd[0], "args": cmd[1:]}:
            return None
        if current is not None:
            if not replace:
                return None
            data = CODEX_BLOCK.sub(b"\n", data).rstrip(b"\n") + b"\n"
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
    entry = (
        {"type": "local", "command": cmd}
        if name == "opencode"
        else {"command": cmd[0], "args": cmd[1:]}
    )
    if servers.get("narrowkey") == entry or ("narrowkey" in servers and not replace):
        return None
    servers["narrowkey"] = entry
    return (json.dumps(obj, indent=2) + "\n").encode()


def check():
    names = sorted(t.name for t in asyncio.run(mcp_server().list_tools()))
    require(len(names) == 6, "tool_discovery_failed")
    # This input fails validation before any request ID, owner prompt or AWS call.
    denied = rpc("request_access", task_id="!setup-probe")
    require("error" in denied, "unexpected_probe_result")
    return names


def manifest(name):
    path = STATE / f"managed-{name}.json"
    return json.loads(path.read_bytes()) if path.exists() else {}


def plan(name):
    """Return {path: (before, after)} for one standalone agent. Empty when already current."""
    folder, settings, _, _ = TARGETS[name]
    root = Path.home()
    skill = root / folder / "narrowkey/SKILL.md"
    path = root / settings
    require(not path.is_symlink() and not skill.is_symlink(), "symlink")
    before = path.read_bytes() if path.exists() else None
    tracked = manifest(name)
    ours = settings in tracked and before is not None
    ours = ours and hashlib.sha256(before).hexdigest() == tracked[settings]
    after = config(before or b"", name, replace=ours)
    changes = {}
    if after is not None:
        changes[path] = (before, after)
    if not skill.exists():
        changes[skill] = (None, SKILL.read_bytes())
    return changes


def install(name, changes):
    root = Path.home()
    tracked = manifest(name)
    written = []
    try:
        for dest, (original, updated) in changes.items():
            require((dest.read_bytes() if dest.exists() else None) == original, "file_changed")
            write(dest, updated)
            written.append(dest)
            tracked[str(dest.relative_to(root))] = hashlib.sha256(updated).hexdigest()
        STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
        write(STATE / f"managed-{name}.json", dumps(tracked).encode())
    except BaseException:
        for dest in written:
            original, updated = changes[dest]
            if dest.read_bytes() == updated:
                if original is None:
                    dest.unlink()
                else:
                    write(dest, original)
        raise


def canonical(agent):
    agent = ALIASES.get(agent, agent)
    require(agent in LABELS, "unknown_agent")
    return agent


def remove():
    for name, (folder, settings, section, _) in TARGETS.items():
        path = STATE / f"managed-{name}.json"
        if not path.is_file():
            continue
        tracked = json.loads(path.read_bytes())
        for relative in (folder + "/narrowkey/SKILL.md", settings):
            target = Path.home() / relative
            if relative not in tracked or not target.is_file() or target.is_symlink():
                continue
            raw = target.read_bytes()
            if hashlib.sha256(raw).hexdigest() != tracked[relative]:
                print("Keeping modified file", target)
                continue
            if relative != settings:
                target.unlink()
                if not any(target.parent.iterdir()):
                    target.parent.rmdir()
            elif name == "codex":
                write(target, CODEX_BLOCK.sub(b"\n", raw).rstrip(b"\n") + b"\n")
            else:
                obj = json.loads(raw)
                obj[section].pop("narrowkey")
                write(target, (json.dumps(obj, indent=2) + "\n").encode())
        path.unlink()
