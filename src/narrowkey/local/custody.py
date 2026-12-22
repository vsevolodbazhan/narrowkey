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
from contextlib import contextmanager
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
    # Both the AWS CLI and botocore resolve the SSO cache relative to HOME.
    # Older installs still use the public cache until the owner accepts migration.
    return {
        **({"HOME": str(private())} if (moved() or {}).get("sso_token") else {}),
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


def sso_key(profile):
    # AWS names modern tokens by session name and legacy tokens by portal URL.
    return profile.get("sso_session") or profile.get("sso_start_url")


def shared_session(profile):
    """Find profiles that would lose access if we removed the public token."""
    text = public_config().read_text() if public_config().exists() else ""
    block = section(text, header(profile))
    if not block and (recorded := moved()) and recorded["profile"] == profile:
        block = recorded["section"]
    key = sso_key(values(block)) if block else None
    if not key:
        return []
    others = []
    for match in HEADER.finditer(text):
        name = match[1].strip()
        if name == header(profile) or not (name == "default" or name.startswith("profile ")):
            continue
        if sso_key(values(section(text, name) or "[x]")) == key:
            others.append(name.removeprefix("profile "))
    return others


def sso_cache(home):
    return home / ".aws/sso/cache"


def isolate_sso(data):
    """Move just this session's cache entry. Leave unrelated AWS sessions alone."""
    profile = values(data["section"])
    key = sso_key(profile)
    if not key or data.get("sso_token"):
        return
    require(not shared_session(data["profile"]), "shared_session")
    token = hashlib.sha1(key.encode(), usedforsecurity=False).hexdigest() + ".json"
    source = sso_cache(Path.home()) / token
    target = sso_cache(private()) / token
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if source.is_file():
        shutil.copy2(source, target)
        target.chmod(0o600)
    config = public_config()
    text = config.read_text() if config.is_file() else ""
    if (name := profile.get("sso_session")) and (block := section(text, f"sso-session {name}")):
        data["session_section"] = block
    data["sso_token"] = token
    record().write_text(json.dumps(data))
    if block := data.get("session_section"):
        config.write_text(text.replace(block, "", 1))
    source.unlink(missing_ok=True)


def move(profile):
    """Copy the profile and its sign-in token into Narrowkey, then remove them from ~/.aws."""
    require(moved() is None, "already_moved")
    config = public_config()
    text = config.read_text()
    block = section(text, header(profile))
    require(block is not None, "profile_not_found")
    found = values(block)
    require(not shared_session(profile), "shared_session")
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
    data = {"profile": profile, "section": block, "token": token}
    record().write_text(json.dumps(data))
    isolate_sso(data)
    config.write_text(config.read_text().replace(block, "", 1).rstrip() + "\n")
    if token:
        (public_cache() / token).unlink(missing_ok=True)


def restore(root=None):
    """Put a moved profile back into ~/.aws. Return its name, or None if nothing was moved."""
    root = root or private()
    path = root / "moved.json"
    if not path.is_file():
        return None
    record = json.loads(path.read_text())
    config = public_config()
    config.parent.mkdir(parents=True, exist_ok=True)
    text = config.read_text() if config.is_file() else ""
    original = text
    if extra := record.get("session_section"):
        name = values(record["section"])["sso_session"]
        existing = section(text, f"sso-session {name}")
        require(not existing or values(existing) == values(extra), "profile_conflict")
        if not existing:
            text = text.rstrip() + "\n\n" + extra.strip() + "\n"
    current = section(text, header(record["profile"]))
    require(not current or values(current) == values(record["section"]), "profile_conflict")
    if current is None:
        text = text.rstrip() + ("\n\n" if text.strip() else "") + record["section"].strip() + "\n"
    if text != original:
        config.write_text(text)
    if sso := record.get("sso_token"):
        source = sso_cache(root) / sso
        target = sso_cache(Path.home()) / sso
        if source.is_file() and not target.exists():
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copy2(source, target)
    token = record.get("token")
    if token and (root / "login-cache" / token).is_file():
        public_cache().mkdir(parents=True, exist_ok=True)
        if not (public_cache() / token).exists():
            shutil.copy2(root / "login-cache" / token, public_cache() / token)
    shutil.rmtree(root)
    return record["profile"]


def public_tokens():
    return {*public_cache().glob("*.json"), *sso_cache(Path.home()).glob("*.json")}


@contextmanager
def replacing():
    """If a switch fails, remove a new public profile that has the name of the held one.

    Without this, the two would conflict when uninstall puts the held profile back.
    """
    held = moved()
    config = public_config()
    before = config.read_text() if config.is_file() else ""
    tokens = public_tokens()
    try:
        yield
    except BaseException:
        if held and section(before, header(held["profile"])) is None:
            drop(header(held["profile"]), before, tokens)
        raise


def drop(name, before, tokens):
    """Remove one section and its sign-in, but only the parts that are newer than before."""
    config = public_config()
    text = config.read_text() if config.is_file() else ""
    block = section(text, name)
    if block is None:
        return
    found = values(block)
    text = text.replace(block, "", 1)
    created = []
    if login := found.get("login_session"):
        created.append(public_cache() / (hashlib.sha256(login.encode()).hexdigest() + ".json"))
    if key := sso_key(found):
        token = hashlib.sha1(key.encode(), usedforsecurity=False).hexdigest() + ".json"
        created.append(sso_cache(Path.home()) / token)
        session = f"sso-session {key}"
        if section(before, session) is None and (extra := section(text, session)):
            text = text.replace(extra, "", 1)
    config.write_text(text)
    for path in created:
        if path not in tokens:
            path.unlink(missing_ok=True)


@contextmanager
def switching(profile):
    """Keep the old copy private until all steps of the switch have succeeded.

    Then put it back in ~/.aws, or delete it if the new profile has the same name.
    """
    previous = moved()
    parked = STATE / "aws-previous"
    require(not parked.exists(), "profile_conflict")
    if previous is None:
        try:
            yield
        except BaseException:
            restore()
            raise
        return
    replaced = previous["profile"] == profile
    private().rename(parked)
    try:
        yield
        if not replaced:
            restore(parked)
    except BaseException:
        restore()
        if private().exists() and not moved():
            shutil.rmtree(private())
        parked.rename(private())
        raise
    if replaced:
        shutil.rmtree(parked)
