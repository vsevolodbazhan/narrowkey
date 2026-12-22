"""Opt-in local integrations. Change only the Narrowkey entry and skill that setup added."""

import asyncio
import hashlib
import json
import os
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


def kind(instance):
    """An instance is a kind such as claude-code, or kind:~/folder for another config folder."""
    return instance.split(":", 1)[0]


def folder(instance):
    return Path(instance.split(":", 1)[1]).expanduser() if ":" in instance else None


def label(instance):
    base = LABELS.get(kind(instance), instance)
    return f"{base} ({instance.split(':', 1)[1]})" if ":" in instance else base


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


def installed(instance):
    if instance in MANUAL:
        return any(Path(p).exists() for p in MANUAL[instance])
    if folder(instance):
        return paths(instance)[0].is_file()
    t = TARGETS[instance]
    found = bool(t.binary and shutil.which(t.binary)) or any(Path(p).exists() for p in t.apps)
    return found or (Path.home() / t.settings).is_file()


# Other config folders: the environment variable the agent reads, and the settings file in it.
FOLDERS = {
    "claude-code": ("CLAUDE_CONFIG_DIR", ".claude-*", ".claude.json"),
    "codex": ("CODEX_HOME", ".codex-*", "config.toml"),
}


def instances():
    """Every agent config, once per real settings file, in list order."""
    found = []
    seen = set()
    for name in [*TARGETS, *MANUAL]:
        candidates = [name]
        if name in FOLDERS:
            variable, pattern, settings = FOLDERS[name]
            home = Path.home()
            dirs = [os.environ.get(variable)]
            dirs += sorted(str(d) for d in home.glob(pattern) if d.is_dir())
            dirs += sorted(str(d) for d in home.glob(pattern + "/*") if d.is_dir())
            for d in dirs:
                if d and (Path(d) / settings).is_file():
                    candidates.append(f"{name}:{short(Path(d))}")
        for candidate in candidates:
            if candidate in MANUAL:
                found.append(candidate)
                continue
            settings_path = paths(candidate)[0]
            key = settings_path.resolve() if settings_path.exists() else settings_path
            if key not in seen:
                seen.add(key)
                found.append(candidate)
    return found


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
    return '\n  "mcp": ' + json.dumps({"narrowkey": entry(kind(name))}) + ("," if comma else "")


def config(data, name, replace=False):
    """Return new settings bytes, or None when the entry is current or belongs to the user."""
    name = kind(name)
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
    name = kind(name)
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


def record(instance):
    slug = re.sub(r"[^a-z0-9]+", "-", instance.lower()).strip("-")
    return STATE / f"managed-{slug}.json"


def manifest(instance):
    path = record(instance)
    data = json.loads(path.read_bytes()) if path.exists() else {}
    if "entries" in data:
        return data
    # Earlier builds stored {path relative to home: sha256} for both files.
    result = {"instance": instance, "entries": {}, "files": {}}
    for relative, digest in data.items():
        if relative == TARGETS[kind(instance)].settings:
            result["entries"]["~/" + relative] = entry(kind(instance))
        else:
            result["files"]["~/" + relative] = digest
    return result


def managed():
    """Instances that setup configured, from their records."""
    found = []
    for path in sorted(STATE.glob("managed-*.json")):
        data = json.loads(path.read_bytes())
        name = data.get("instance") or path.stem.removeprefix("managed-")
        if kind(name) in TARGETS:
            found.append(name)
    return found


def paths(instance):
    name = kind(instance)
    t = TARGETS[name]
    root = Path.home()
    base = folder(instance)
    if base is None:
        settings = root / t.settings
        skills = root / t.skills if t.skills else None
    elif name == "claude-code":
        settings, skills = base / ".claude.json", base / "skills"
    else:  # Codex reads skills from ~/.agents/skills for every CODEX_HOME.
        settings = base / Path(t.settings).name
        skills = root / t.skills if t.skills else None
    return settings, skills / "narrowkey/SKILL.md" if skills else None


def plan(instance):
    """Return {path: (before, after)} for one agent config. Empty when already current."""
    name = kind(instance)
    path, skill = paths(instance)
    require(not path.is_symlink() and not (skill and skill.is_symlink()), "symlink")
    before = path.read_bytes() if path.exists() else None
    ours = manifest(instance)["entries"].get(short(path))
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


def install(instance, changes):
    tracked = manifest(instance)
    tracked["instance"] = instance
    path, skill = paths(instance)
    written = []
    try:
        for dest, (original, updated) in changes.items():
            current = dest.read_bytes() if dest.exists() else None
            if dest == skill and current == updated and not dest.is_symlink():
                # Another Codex instance in this setup may have installed the shared skill.
                # Leave its ownership record with the instance that wrote it.
                continue
            require(current == original, "file_changed")
            write(dest, updated)
            written.append(dest)
            if dest == path:
                tracked["entries"][short(dest)] = entry(kind(instance))
            else:
                tracked["files"][short(dest)] = hashlib.sha256(updated).hexdigest()
        STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
        write(record(instance), dumps(tracked).encode())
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
    name = ALIASES.get(kind(agent), kind(agent))
    require(name in LABELS, "unknown_agent")
    return name + (":" + agent.split(":", 1)[1] if ":" in agent else "")


def remove_skill(skill, digest, remaining, kept):
    """Keep a shared skill tracked until its last agent config is disconnected."""
    for other in remaining:
        if paths(other)[1] == skill:
            tracked = manifest(other)
            tracked["files"].setdefault(short(skill), digest)
            write(record(other), dumps(tracked).encode())
            return
    if skill.is_symlink() or skill.parent.is_symlink():
        kept.append(skill)
    elif skill.is_file():
        if hashlib.sha256(skill.read_bytes()).hexdigest() != digest:
            kept.append(skill)
            return
        skill.unlink()
        if not any(skill.parent.iterdir()):
            skill.parent.rmdir()


def remove(names=None):
    """Undo what setup added. Keep files and entries that the user changed since."""
    kept = []
    instances = managed()
    remaining = [] if names is None else [n for n in instances if n not in names]
    for instance in instances if names is None else names:
        if not record(instance).is_file():
            continue
        tracked = manifest(instance)
        path, skill = paths(instance)
        written = tracked["entries"].get(short(path))
        if written is not None and path.is_symlink():
            kept.append(path)
        elif written is not None and path.is_file():
            try:
                updated = unconfig(path.read_bytes(), instance, written)
            except Error, ValueError, AttributeError:
                updated = None
            if updated is None:
                kept.append(path)
            else:
                write(path, updated)
        if skill and short(skill) in tracked["files"]:
            remove_skill(skill, tracked["files"][short(skill)], remaining, kept)
        record(instance).unlink()
    return kept
