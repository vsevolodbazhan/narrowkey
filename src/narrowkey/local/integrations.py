"""Opt-in local integrations. Change only the Narrowkey entry and skill that setup added."""

import asyncio
import hashlib
import json
import re
import shutil
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

from .client import mcp_server
from .schema import Error, dumps, require, unique
from .transport import STATE, rpc


@dataclass(frozen=True)
class Target:
    settings: str  # relative to home
    section: str
    skills: str | None = None  # relative to home
    binary: str | None = None
    apps: tuple[str, ...] = ()
    jsonc: bool = False


DESKTOP = (
    "Library/Application Support/Claude/claude_desktop_config.json"
    if sys.platform == "darwin"
    else ".config/Claude/claude_desktop_config.json"
)
TARGETS = {
    "codex": Target(".codex/config.toml", "mcp_servers", ".agents/skills", "codex"),
    "claude-code": Target(".claude.json", "mcpServers", ".claude/skills", "claude"),
    "gemini": Target(".gemini/settings.json", "mcpServers", ".gemini/skills", "gemini"),
    "opencode": Target(
        ".config/opencode/opencode.json",
        "mcp",
        ".config/opencode/skills",
        "opencode",
        jsonc=True,
    ),
    "claude-desktop": Target(DESKTOP, "mcpServers", apps=("/Applications/Claude.app",)),
}
# Hosts whose MCP settings Narrowkey does not edit. Setup shows the command to add.
MANUAL = {"t3-code": ("/Applications/T3 Code.app", "/Applications/T3 Code (Nightly).app")}
LABELS = {
    "codex": "Codex",
    "claude-code": "Claude Code",
    "gemini": "Gemini CLI",
    "opencode": "OpenCode",
    "claude-desktop": "Claude Desktop",
    "t3-code": "T3 Code",
}
ALIASES = {"claude": "claude-code", "t3": "t3-code", "gemini-cli": "gemini"}
SKILL = Path(__file__).with_name("SKILL.md")
CODEX_BLOCK = re.compile(rb"\n?\[mcp_servers\.narrowkey\]\n(?:(?!\[)[^\n]*\n?)*")


def label(name):
    return LABELS.get(name, name)


def short(path):
    try:
        return "~/" + str(Path(path).relative_to(Path.home()))
    except ValueError:
        return str(path)


def server(name):
    return [sys.executable, "-I", "-m", "narrowkey", "mcp", "--client", name]


def entry(name):
    cmd = server(name)
    if name == "opencode":
        return {"type": "local", "command": cmd}
    return {"command": cmd[0], "args": cmd[1:]}


def manual_command(name):
    script = Path(sys.executable).with_name("narrowkey")
    on_path = shutil.which("narrowkey")
    if on_path and script.exists() and Path(on_path).resolve() == script.resolve():
        return f"narrowkey mcp --client {name}"
    if script.exists():
        return f"{script} mcp --client {name}"
    return " ".join(server(name))


def installed(name):
    if name in MANUAL:
        return any(Path(p).exists() for p in MANUAL[name])
    t = TARGETS[name]
    found = bool(t.binary and shutil.which(t.binary)) or any(Path(p).exists() for p in t.apps)
    return found or (Path.home() / t.settings).is_file()


def narrowkey_entry(value):
    """True for an entry that any Narrowkey version wrote. Custom entries stay untouched."""
    text = json.dumps(value)
    return '"narrowkey", "mcp"' in text or "narrowkey mcp" in text


def write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(raw)
    temp = Path(f.name)
    try:
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


# JSON with comments and trailing commas, as OpenCode accepts.


def _skip(text, i):
    """Skip whitespace and comments from position i."""
    while i < len(text):
        if text[i].isspace():
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = len(text) if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = len(text) if end < 0 else end + 2
        else:
            break
    return i


def plain(text):
    """Remove comments and trailing commas outside strings."""
    out = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == '"':
            j = i + 1
            while j < len(text) and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i : j + 1])
            i = j + 1
        elif text.startswith(("//", "/*"), i):
            i = _skip(text, i)
        elif c == "," and _skip(text, i + 1) < len(text) and text[_skip(text, i + 1)] in "}]":
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def load(raw, target):
    """Return (object, strict). Raise Error("unreadable") for files we cannot parse."""
    text = raw.decode() if raw else "{}"
    try:
        return json.loads(text, object_pairs_hook=unique), True
    except ValueError, Error:
        if not target.jsonc:
            raise Error("unreadable") from None
    try:
        return json.loads(plain(text), object_pairs_hook=unique), False
    except ValueError, Error:
        raise Error("unreadable") from None


def snippet(name, comma):
    return '\n  "mcp": ' + json.dumps({"narrowkey": entry(name)}) + ("," if comma else "")


def config(data, name, replace=False):
    """Return new settings bytes, or None when the entry is current or belongs to the user."""
    t = TARGETS[name]
    want = entry(name)
    if name == "codex":
        current = tomllib.loads(data.decode()).get(t.section, {}).get("narrowkey")
        if current == want:
            return None
        if current is not None:
            if not (replace or narrowkey_entry(current)):
                return None
            data = CODEX_BLOCK.sub(b"\n", data).rstrip(b"\n") + b"\n"
        addition = (
            f"\n[mcp_servers.narrowkey]\ncommand = {json.dumps(want['command'])}\n"
            f"args = {json.dumps(want['args'])}\n"
        ).encode()
        tomllib.loads((data + addition).decode())
        return data + addition
    obj, strict = load(data, t)
    require(isinstance(obj, dict), "unreadable")
    servers = obj.get(t.section, {})
    require(isinstance(servers, dict), "unreadable")
    current = servers.get("narrowkey")
    if current == want or (current is not None and not (replace or narrowkey_entry(current))):
        return None
    if strict:
        obj.setdefault(t.section, {})["narrowkey"] = want
        return (json.dumps(obj, indent=2) + "\n").encode()
    # Keep the user's comments and layout: insert one line after the opening brace.
    require(t.section not in obj, "edit_by_hand")
    text = data.decode()
    start = _skip(text, 0)
    require(start < len(text) and text[start] == "{", "unreadable")
    empty = text[_skip(text, start + 1)] == "}"
    result = text[: start + 1] + snippet(name, not empty) + text[start + 1 :]
    require(json.loads(plain(result))[t.section]["narrowkey"] == want)
    return result.encode()


def unconfig(data, name, written):
    """Remove the entry setup wrote. Return None if it changed or is gone."""
    t = TARGETS[name]
    if name == "codex":
        current = tomllib.loads(data.decode()).get(t.section, {}).get("narrowkey")
        if current != written:
            return None
        return CODEX_BLOCK.sub(b"\n", data).rstrip(b"\n") + b"\n"
    obj, strict = load(data, t)
    if obj.get(t.section, {}).get("narrowkey") != written:
        return None
    if strict:
        obj[t.section].pop("narrowkey")
        return (json.dumps(obj, indent=2) + "\n").encode()
    text = data.decode()
    for comma in (True, False):
        piece = snippet(name, comma)
        if piece in text:
            return text.replace(piece, "", 1).encode()
    return None


def check():
    names = sorted(t.name for t in asyncio.run(mcp_server().list_tools()))
    require(len(names) == 6, "tool_discovery_failed")
    # This input fails validation before any request ID, owner prompt or AWS call.
    denied = rpc("request_access", task_id="!setup-probe")
    require("error" in denied, "unexpected_probe_result")
    return names


def manifest(name):
    path = STATE / f"managed-{name}.json"
    data = json.loads(path.read_bytes()) if path.exists() else {}
    if "entries" in data:
        return data
    # Earlier builds stored {path relative to home: sha256} for both files.
    result = {"entries": {}, "files": {}}
    for relative, digest in data.items():
        if relative == TARGETS[name].settings:
            result["entries"]["~/" + relative] = entry(name)
        else:
            result["files"]["~/" + relative] = digest
    return result


def paths(name):
    t = TARGETS[name]
    root = Path.home()
    skill = root / t.skills / "narrowkey/SKILL.md" if t.skills else None
    return root / t.settings, skill


def plan(name):
    """Return {path: (before, after)} for one agent. Empty when already current."""
    path, skill = paths(name)
    require(not path.is_symlink() and not (skill and skill.is_symlink()), "symlink")
    before = path.read_bytes() if path.exists() else None
    ours = manifest(name)["entries"].get(short(path))
    current = None
    if before is not None and name != "codex":
        current = load(before, TARGETS[name])[0].get(TARGETS[name].section, {}).get("narrowkey")
    after = config(before or b"", name, replace=bool(ours) and current == ours)
    changes = {}
    if after is not None:
        changes[path] = (before, after)
    if skill and not skill.exists():
        changes[skill] = (None, SKILL.read_bytes())
    return changes


def install(name, changes):
    tracked = manifest(name)
    path, _ = paths(name)
    written = []
    try:
        for dest, (original, updated) in changes.items():
            require((dest.read_bytes() if dest.exists() else None) == original, "file_changed")
            write(dest, updated)
            written.append(dest)
            if dest == path:
                tracked["entries"][short(dest)] = entry(name)
            else:
                tracked["files"][short(dest)] = hashlib.sha256(updated).hexdigest()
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


def remove(names=None):
    """Undo what setup added. Keep files and entries that the user changed since."""
    kept = []
    for name in names or TARGETS:
        record = STATE / f"managed-{name}.json"
        if name not in TARGETS or not record.is_file():
            continue
        tracked = manifest(name)
        path, skill = paths(name)
        written = tracked["entries"].get(short(path))
        if written is not None and path.is_file() and not path.is_symlink():
            try:
                updated = unconfig(path.read_bytes(), name, written)
            except Error, ValueError:
                updated = None
            if updated is None:
                kept.append(path)
            else:
                write(path, updated)
        if skill and short(skill) in tracked["files"] and skill.is_file():
            if hashlib.sha256(skill.read_bytes()).hexdigest() == tracked["files"][short(skill)]:
                skill.unlink()
                if not any(skill.parent.iterdir()):
                    skill.parent.rmdir()
            else:
                kept.append(skill)
        record.unlink()
    return kept
