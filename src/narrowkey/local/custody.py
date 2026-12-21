"""Move one AWS profile out of ~/.aws so agents cannot use it without asking.

This changes where agents look, not what the OS allows: a process that runs as the same
user can still read Narrowkey's state folder. Setup asks before each move, and uninstall
puts the profile back.
"""

import configparser
import hashlib
import json
import os
import re
import shutil
from pathlib import Path

from .catalog import STATE
from .schema import require


def private():
    return STATE / "aws"


def record():
    return private() / "moved.json"


HEADER = re.compile(r"^\s*\[([^\]]+)\]\s*$", re.M)


def public_config():
    return Path.home() / ".aws/config"


def public_cache():
    return Path.home() / ".aws/login/cache"


def environment():
    """Variables that point the AWS SDK and CLI at the private copy."""
    return {
        "AWS_CONFIG_FILE": str(private() / "config"),
        "AWS_SHARED_CREDENTIALS_FILE": str(private() / "credentials"),
        "AWS_LOGIN_CACHE_DIRECTORY": str(private() / "login-cache"),
    }


def header(profile):
    return "default" if profile == "default" else f"profile {profile}"


def section(text, name):
    """Return the exact text of one [name] section, or None."""
    heads = list(HEADER.finditer(text))
    for i, match in enumerate(heads):
        if match.group(1).strip() == name:
            end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
            return text[match.start() : end]
    return None


def values(block):
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string(block)
    return dict(parser[parser.sections()[0]])


def moved():
    return json.loads(record().read_text()) if record().is_file() else None


def movable(profile):
    """True if the profile lives in ~/.aws/config and the SDK reads that file."""
    if os.environ.get("AWS_CONFIG_FILE") or os.environ.get("AWS_LOGIN_CACHE_DIRECTORY"):
        return False
    config = public_config()
    return config.is_file() and section(config.read_text(), header(profile)) is not None


def shared_session(profile):
    """Other profiles that use the same IAM Identity Center session. They keep their access."""
    text = public_config().read_text()
    mine = values(section(text, header(profile)) or "[x]\n").get("sso_session")
    if not mine:
        return []
    others = []
    for match in HEADER.finditer(text):
        name = match.group(1).strip()
        if (
            name.startswith("profile ")
            and name != header(profile)
            and values(section(text, name) or "[x]\n").get("sso_session") == mine
        ):
            others.append(name.removeprefix("profile "))
    return others


def move(profile):
    """Copy the profile and its sign-in token into Narrowkey, then remove them from ~/.aws."""
    require(moved() is None, "already_moved")
    config = public_config()
    text = config.read_text()
    block = section(text, header(profile))
    require(block is not None, "profile_not_found")
    found = values(block)
    private().mkdir(mode=0o700, parents=True, exist_ok=True)
    (private() / "login-cache").mkdir(mode=0o700, exist_ok=True)
    extra = ""
    if found.get("sso_session"):
        extra = section(text, f"sso-session {found['sso_session']}") or ""
    (private() / "config").write_text(
        block.rstrip() + "\n" + ("\n" + extra.rstrip() + "\n" if extra else "")
    )
    (private() / "credentials").touch(mode=0o600)
    token = None
    if found.get("login_session"):
        token = hashlib.sha256(found["login_session"].encode()).hexdigest() + ".json"
        source = public_cache() / token
        if source.is_file():
            shutil.copy2(source, private() / "login-cache" / token)
    if not (private() / "config.backup").exists():
        (private() / "config.backup").write_text(text)
    record().write_text(json.dumps({"profile": profile, "section": block, "token": token}))
    config.write_text(text.replace(block, "", 1).rstrip() + "\n")
    if token:
        (public_cache() / token).unlink(missing_ok=True)


def restore():
    """Put a moved profile back into ~/.aws. Return its name, or None if nothing was moved."""
    record = moved()
    if record is None:
        return None
    config = public_config()
    config.parent.mkdir(parents=True, exist_ok=True)
    text = config.read_text() if config.is_file() else ""
    if section(text, header(record["profile"])) is None:
        config.write_text(
            text.rstrip() + ("\n\n" if text.strip() else "") + record["section"].strip() + "\n"
        )
    token = record.get("token")
    if token and (private() / "login-cache" / token).is_file():
        public_cache().mkdir(parents=True, exist_ok=True)
        if not (public_cache() / token).exists():
            shutil.copy2(private() / "login-cache" / token, public_cache() / token)
    shutil.rmtree(private())
    return record["profile"]
