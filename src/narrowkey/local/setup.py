"""Development onboarding in one terminal. The broker trusts this terminal's owner socket."""

import os
import plistlib
import subprocess  # nosec B404
import sys
import time
from contextlib import suppress
from pathlib import Path

import typer

from . import BUILD, custody, integrations, provider, ui, wizard
from .broker import TRUST_NOTE, WARNING, forget_login_and_clients
from .iam import regions
from .integrations import LABELS, MANUAL
from .presentation import describe, literal, policy_mode, role
from .provider import clean_env
from .schema import Error, dumps, require
from .transport import STATE, broker_lock, connect, owner, request, rpc

# Tests run a disposable service under another label and home directory.
LABEL = os.environ.get("NARROWKEY_SERVICE_LABEL", "io.narrowkey.broker")


def diagnostic():
    aws = Path.home() / ".aws"
    return {
        "warning": WARNING,
        "external_trust": "unknown",
        "environment": sorted(k for k in os.environ if k.startswith("AWS_")),
        "accessible": [
            str(aws / name)
            for name in ("config", "credentials", "sso/cache", "login/cache", "cli/cache")
            if (aws / name).exists()
        ],
    }


def interactive():
    require(sys.stdin.isatty() and sys.stdout.isatty(), "terminal_required")


# Service management


def service():
    args = [sys.executable, "-I", "-m", "narrowkey", "serve"]
    if sys.platform == "darwin":
        path = Path.home() / f"Library/LaunchAgents/{LABEL}.plist"
        data = plistlib.dumps(
            {
                "Label": LABEL,
                "ProgramArguments": args,
                "RunAtLoad": True,
                "KeepAlive": {"SuccessfulExit": False},
                "EnvironmentVariables": clean_env(),
                "StandardErrorPath": str(STATE / "broker.log"),
            }
        )
    else:
        path = Path.home() / f".config/systemd/user/{LABEL}.service"
        command = " ".join(f'"{a}"' for a in args).replace("%", "%%")
        data = (
            "[Unit]\nDescription=Narrowkey\n[Service]\nExecStart="
            + command
            + "\nRestart=on-failure\n[Install]\nWantedBy=default.target\n"
        ).encode()
    return path, data


def launchctl(*args):
    return subprocess.run(  # noqa: S603  # nosec B603
        ["/bin/launchctl", *args], capture_output=True, text=True, check=False
    )


def systemctl(*args):
    return subprocess.run(  # noqa: S603  # nosec B603
        ["/usr/bin/systemctl", "--user", *args], capture_output=True, text=True, check=False
    )


def manager():
    return Path("/bin/launchctl" if sys.platform == "darwin" else "/usr/bin/systemctl").exists()


def domain():
    return f"gui/{os.getuid()}"


def loaded():
    if sys.platform == "darwin":
        return launchctl("print", f"{domain()}/{LABEL}").returncode == 0
    return systemctl("is-enabled", f"{LABEL}.service").returncode == 0


def install_service(restart=False):
    """Write the unit and (re)start it. Replace only the file with our own label."""
    require(manager(), "no_service_manager")
    path, data = service()
    path.parent.mkdir(parents=True, exist_ok=True)
    changed = not path.exists() or path.read_bytes() != data
    if changed:
        path.write_bytes(data)
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    (STATE / "registered").write_text(str(path))
    if sys.platform == "darwin":
        if loaded() and (changed or not restart):
            launchctl("bootout", f"{domain()}/{LABEL}")
            for _ in range(50):
                if not loaded():
                    break
                time.sleep(0.1)
        if not loaded():
            result = launchctl("bootstrap", domain(), str(path))
            require(result.returncode == 0 or loaded(), "service_start_failed")
        else:
            require(launchctl("kickstart", "-k", f"{domain()}/{LABEL}").returncode == 0)
    else:
        systemctl("daemon-reload")
        result = systemctl("enable", f"{LABEL}.service")
        require(result.returncode == 0, "service_start_failed")
        require(systemctl("restart", f"{LABEL}.service").returncode == 0, "service_start_failed")


def wait_ready(build=None, seconds=20.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            info = rpc("status")
            if build is None or info.get("build") == build:
                return info
        except OSError:
            pass
        time.sleep(0.2)
    log = STATE / "broker.log"
    lines = log.read_text(errors="replace").strip().splitlines() if log.is_file() else []
    if lines:
        ui.error(lines[-1][:200])
    raise Error("service_unavailable")


def ensure_service():
    """Return (status, registered now). Wait for a service that is starting or restarting."""
    try:
        return rpc("status"), False
    except OSError:
        pass
    if (STATE / "registered").is_file() and manager() and loaded():
        try:
            return wait_ready(seconds=10), False
        except Error:
            pass
    require(manager(), "no_service_manager")
    install_service()
    return wait_ready(), True


def restart():
    require((STATE / "registered").is_file() and manager(), "foreground_broker")
    install_service(restart=True)
    return wait_ready(BUILD)


def unregister():
    path, _ = service()
    record = STATE / "registered"
    if not record.is_file() or record.read_text() != str(path):
        return
    if sys.platform == "darwin":
        launchctl("bootout", f"{domain()}/{LABEL}")
    else:
        systemctl("disable", "--now", f"{LABEL}.service")
    path.unlink(missing_ok=True)
    record.unlink()


def clear_setup():
    """Forget agent trust and the old profile even if the broker was already offline."""
    journal = STATE / "journal.sqlite"
    if journal.is_file():
        for name in forget_login_and_clients(journal):
            if name in MANUAL:
                ui.warn(f"Remove the Narrowkey MCP server from {LABELS[name]} by hand.")
    for name in ("keep-profile", "skipped-agents"):
        (STATE / name).unlink(missing_ok=True)
    for name in ("owner", "broker"):
        if (STATE / name).is_socket():
            (STATE / name).unlink()


def uninstall():
    interactive()
    ui.title("Undo Narrowkey setup")
    typer.echo("  This stops the service and removes managed MCP entries and skills.")
    typer.echo("  Narrowkey forgets the login and trusted agents. Policy and audit history stay.")
    if custody.moved():
        ui.warn("Restoring the AWS profile lets agents use it directly again.")
    if not ui.confirm("Continue?"):
        raise typer.Exit(1)
    if STATE.exists():
        with suppress(OSError):
            owner("uninstall")
        unregister()
        with broker_lock(wait=5):
            clear_setup()
            for path in integrations.remove():
                ui.warn(f"Kept {integrations.short(path)} because it changed after setup.")
            if name := custody.restore():
                ui.done(f"Put {literal(name)} back in ~/.aws/config")
    ui.done("Setup undone. The Narrowkey package is still installed.")


# Sign-in and summary


def sign_in(profile, home, private=False):
    try:
        return owner("sign_in", profile=profile, home=home, private=private)["principal"]
    except Error as exc:
        if str(exc) != "login_required":
            raise
    typer.echo(f"\n  Opening the browser to sign in to {literal(profile)}…")
    who = owner("sign_in", profile=profile, home=home, browser=True, private=private)
    ui.done("Signed in")
    return who["principal"]


def kept(profile=None):
    path = STATE / "keep-profile"
    if profile is not None:
        path.write_text(profile)
    return path.read_text() if path.is_file() else None


def shared_warning(profile):
    others = custody.shared_session(profile)
    if not others:
        return False
    names = ", ".join(literal(n) for n in others)
    ui.warn(f"The SSO session stays public. Shared with {names}.")
    ui.warn("Create a profile with a separate SSO session to move it into Narrowkey.")
    return True


def wants_move(profile, quiet=False):
    if not custody.movable(profile) or kept() == profile:
        if not quiet:
            typer.echo(f"\n  {WARNING}")
        return False
    if shared_warning(profile):
        return False
    typer.echo(f"\n  Agents can use the {literal(profile)} profile directly and skip Narrowkey.")
    if not ui.confirm("Move it into Narrowkey? The AWS CLI will no longer see it.", True):
        kept(profile)
        return False
    return True


def offer_move(profile, home, quiet=False):
    if not wants_move(profile, quiet):
        return False
    with custody.switching(profile):
        custody.move(profile)
        sign_in(profile, home, private=True)
    ui.done(f"Moved {literal(profile)} out of ~/.aws/config")
    return True


def summary(who, home, policy=None, clients=None):
    typer.echo()
    ui.row("AWS account", literal(who["Account"]))
    ui.row("Role" if ":assumed-role/" in who["Arn"] else "Identity", literal(role(who)))
    ui.row("Regions", "Any")
    if policy is None:
        ui.row("Local protection", "Development")
        return
    ui.row("Decisions", policy_mode(policy) if policy else "Not set")
    ui.row("Agents", ", ".join(integrations.label(n) for n in configured(clients)) or "None")


def overview(info, policy, rows=(), warnings=()):
    """Human status for narrowkey status and doctor in a terminal. Warnings come last."""
    ui.title("Narrowkey")
    who = info.get("principal") or info.get("saved_principal")
    if not who:
        typer.echo("  Not set up. Run narrowkey setup.")
        return
    summary(who, info.get("home"), policy, info.get("clients"))
    ui.row("Signed in", "Yes" if info.get("principal") else "No. Run narrowkey login.")
    ui.row("Access", "Locked. Run narrowkey resume --all." if info.get("locked") else "Open")
    ui.row("Terminal", "narrowkey approve is open" if info.get("owner") else "Not open")
    for label, value in rows:
        ui.row(label, value)
    notes: list[str] = list(warnings)
    if info.get("build") != BUILD:
        notes.append("A newer version is installed. Run narrowkey setup to restart.")
    if notes:
        typer.echo()
    for note in notes:
        ui.warn(note)


def checkup(diagnostic, policy):
    """Human doctor report. Names files and variables, never their values."""
    if diagnostic.get("error") == "broker_offline":
        ui.title("Narrowkey")
        ui.error("The Narrowkey service is not running. Run narrowkey setup.")
        return
    rows = [("Agent tools", f"{len(diagnostic.get('tools') or [])} available")]
    if diagnostic.get("environment"):
        rows.append(("AWS variables", ", ".join(diagnostic["environment"])))
    readable = [str(Path(p)).replace(str(Path.home()), "~") for p in diagnostic["accessible"]]
    rows += [("Agents can read" if i == 0 else "", path) for i, path in enumerate(readable)]
    notes = [diagnostic["warning"], *([TRUST_NOTE] if diagnostic.get("principal") else [])]
    overview(diagnostic, policy, rows, notes)


def choose_profile():
    """Narrowkey calls AWS sign-in from the profile's region. Requests may use any region."""
    profile, region = wizard.profile_choice()
    return profile, region if region in regions() else "us-east-1"


def decisions(account, home):
    owner("policy_apply", candidate=wizard.proposal(account, home))


def configured(clients):
    """Agent configs that setup manages, plus manual hosts the broker trusts."""
    found = [*integrations.managed(), *(n for n in MANUAL if n in (clients or []))]
    order = integrations.instances()
    return sorted(found, key=lambda n: order.index(n) if n in order else len(order))


def skipped(names=None):
    """Agent configs the user cleared when setup offered them. Do not offer them again."""
    path = STATE / "skipped-agents"
    known = set(path.read_text().split()) if path.is_file() else set()
    if names is not None:
        path.write_text("\n".join(sorted(known | set(names))) + "\n")
    return known


def unconnected(current):
    """Installed agent configs that setup has not connected or offered before."""
    return [
        n
        for n in integrations.instances()
        if n not in MANUAL and n not in current and n not in skipped() and integrations.installed(n)
    ]


def agents(current, agent=None, extra=()):
    """Return (selected instances, applied plans). Trust follows the selection."""
    names = integrations.instances()
    if agent:
        wanted = integrations.canonical(agent)
        names += [] if wanted in names else [wanted]
        selected = [n for n in names if n in {*current, wanted}]
    else:
        preselect = [*current, *extra] or [
            n for n in names if n not in MANUAL and integrations.installed(n)
        ]
        picks = ui.choose(
            "Agent integrations",
            [integrations.label(n) for n in names],
            multiple=True,
            selected=[names.index(n) for n in preselect if n in names],
        )
        selected = [names[i] for i in picks]
    plans = {}
    for name in [n for n in selected if n not in MANUAL]:
        try:
            plans[name] = integrations.plan(name)
        except (Error, ValueError, OSError, TypeError) as exc:
            ui.warn(f"Skipped {integrations.label(name)}: {skip_reason(name, exc)}.")
            selected.remove(name)
    plans = {n: c for n, c in plans.items() if c}
    if plans:
        # List every selected agent with its config, not only the ones that change.
        typer.echo()
        width = max(18, *(len(integrations.label(n)) + 2 for n in selected))
        for name in selected:
            if name in MANUAL:
                where = f"{LABELS[name]} settings, by hand"
            elif name in plans:
                where = ", ".join(integrations.short(p) for p in plans[name])
            else:
                where = integrations.short(integrations.paths(name)[0])
            ui.row(integrations.label(name), where, width)
        if not ui.confirm("Apply?", default=True):
            return current, {}
    for name, changes in plans.items():
        try:
            integrations.install(name, changes)
        except Error, ValueError, OSError, TypeError:
            ui.warn(f"Could not configure {integrations.label(name)}. Its settings changed.")
            selected.remove(name)
    owner("clients", names=sorted({integrations.kind(n) for n in selected}))
    for name in [n for n in current if n not in selected]:
        for path in integrations.remove([name]) if name not in MANUAL else []:
            ui.warn(f"Kept {integrations.short(path)} because it changed after setup.")
        ui.done(f"{integrations.label(name)} disconnected")
    return selected, plans


def skip_reason(name, exc):
    path = integrations.short(integrations.paths(name)[0])
    return {
        "unreadable": f"{path} could not be read",
        "edit_by_hand": f"{path} already has an mcp section. Add narrowkey there by hand",
        "symlink": f"{path} is a symbolic link",
    }.get(str(exc), f"{path} could not be read")


def connected(selected, plans):
    for name in plans:
        ui.done(f"{integrations.label(name)} connected")
    for name in selected:
        if name in MANUAL:
            ui.warn(f"Add this MCP server in {LABELS[name]} settings:")
            typer.echo(f"      {integrations.manual_command(name)}")
    if plans:
        try:
            integrations.check()
        except Error, OSError:
            ui.warn("Could not reach the Narrowkey tools. Run narrowkey doctor.")
        names = list(dict.fromkeys(LABELS[integrations.kind(n)] for n in plans))
        joined = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
        typer.echo(f"  Restart {joined} to load Narrowkey.")


def finish(selected):
    typer.secho("\nSetup complete", bold=True)
    if selected:
        typer.echo("Ask an agent to do something on AWS. You approve in the conversation.")
    else:
        typer.echo("Ask an agent to do something on AWS. Approve with narrowkey approve.")


def first_run(agent, skip, registered):
    profile, home = choose_profile()
    if custody.moved():
        switch_profile(rpc("status"), {}, profile, home)
    else:
        who = sign_in(profile, home)
        summary(who, home)
        offer_move(profile, home)
        decisions(who["Account"], home)
    selected, plans = ([], {}) if skip else agents([], agent)
    typer.echo()
    if registered:
        ui.done("Narrowkey starts when you sign in")
    connected(selected, plans)
    finish(selected)


def change_profile(info, policy):
    switch_profile(info, policy, *choose_profile())


def switch_profile(info, policy, profile, region):
    # Validate without committing a new broker login or invalidating active tasks.
    try:
        new = provider.call(op="login", profile=profile, home=region)
    except Error as exc:
        if str(exc) != "login_required":
            raise
        typer.echo(f"  Opening the browser to sign in to {literal(profile)}…")
        new = provider.call(op="login", profile=profile, home=region, browser=True)
    summary(new, region)
    move = wants_move(profile)
    candidate = None
    if new["Account"] != policy.get("account") or region != policy.get("sts_region"):
        candidate = wizard.proposal(new["Account"], region)
    previous = custody.moved()
    committed = False
    try:
        with custody.switching(profile):
            if move:
                custody.move(profile)
            actual = sign_in(profile, region, private=move)
            committed = True
            require(actual == new, "identity_changed")
            if candidate:
                owner("policy_apply", candidate=candidate)
    except BaseException:
        if committed and info.get("profile"):
            sign_in(info["profile"], info["home"], info.get("private", False))
            if policy and candidate:
                owner("policy_apply", candidate=dumps(policy))
        raise
    if previous:
        ui.done(f"Put {literal(previous['profile'])} back in ~/.aws/config")
    if move:
        ui.done(f"Moved {literal(profile)} out of ~/.aws/config")


def offer_cache_migration():
    data = custody.moved()
    if not data or data.get("sso_token") or not custody.sso_key(custody.values(data["section"])):
        return
    if not shared_warning(data["profile"]) and ui.confirm(
        "The SSO token is still public. Move it into Narrowkey?", True
    ):
        custody.isolate_sso(data)
        ui.done("Moved the SSO token into Narrowkey")


def offer_new_agents(current, agent, skip):
    """Offer installed agent configs that are not connected, then finish."""
    selected, plans = current, {}
    fresh = [] if agent or skip else unconnected(current)
    if fresh:
        typer.echo(f"\n  Not connected yet: {', '.join(integrations.label(n) for n in fresh)}")
        selected, plans = agents(current, extra=fresh)
        skipped([n for n in fresh if n not in selected])
    if plans:
        typer.echo()
        connected(selected, plans)
    finish(selected)


def rerun(info, policy, agent, skip, shown):
    home = info["home"]
    try:
        who = sign_in(info["profile"], home, info.get("private", False))
    except Error as exc:
        if str(exc) != "profile_not_found":
            raise
        # The saved profile is gone from ~/.aws/config: choose another one instead of failing.
        typer.echo()
        ui.warn(f"The {literal(info['profile'])} profile is no longer in ~/.aws/config.")
        change_profile(info, policy)
        offer_new_agents(configured(info.get("clients")), agent, skip)
        return
    clients = info.get("clients") or []
    if not shown:
        summary(who, home, policy, clients)
    if info.get("private"):
        offer_cache_migration()
    else:
        offer_move(info["profile"], home, quiet=True)
    current = configured(clients)
    selected, plans = current, {}
    fresh = [] if agent or skip else unconnected(current)
    if fresh:
        # A new agent config would otherwise stay hidden behind the Agents menu.
        names = ", ".join(integrations.label(n) for n in fresh)
        typer.echo(f"\n  Not connected yet: {names}")
        selected, plans = agents(current, extra=fresh)
        skipped([n for n in fresh if n not in selected])
        choice = None
    elif agent or skip:
        choice = 3 if agent else 0
    else:
        choice = ui.choose(
            "What do you want to change?", ["Nothing", "AWS profile", "Decisions", "Agents"]
        )
    if choice == 1:
        change_profile(info, policy)
    elif choice == 2:
        decisions(who["Account"], home)
    elif choice == 3:
        selected, plans = agents(current, agent)
    if plans or any(n in MANUAL for n in selected if n not in current):
        typer.echo()
        connected(selected, plans)
    finish(selected)


def setup(agent, skip):
    interactive()
    ui.title("Narrowkey setup")
    info, registered = ensure_service()
    shown = False
    if info.get("build") != BUILD:
        policy = safe_policy()
        saved = info.get("saved_principal")
        if saved and policy:
            summary(saved, info["home"], policy, info.get("clients"))
            shown = True
        typer.echo()
        if not ui.confirm("Restart Narrowkey to use the new version? Active tasks end.", True):
            raise Error("restart_declined")
        info = restart()
        ui.done("Narrowkey restarted")
    policy = safe_policy()
    if info.get("saved_principal") and info.get("profile") and policy:
        rerun(info, policy, agent, skip, shown)
    else:
        first_run(agent, skip, registered)


def safe_policy():
    try:
        policy = rpc("policy_show")
    except OSError:
        return {}
    return policy if isinstance(policy, dict) and "error" not in policy else {}


# Owner terminal


def approve():
    try:
        decide()
    except KeyboardInterrupt, typer.Abort:
        typer.echo("\n  Stopped. Pending requests were declined.")


def decide():
    interactive()
    with connect(True) as sock:
        result = request(sock, "pair", {})
        require(result.get("paired"), result.get("error", "not_paired"))
        ui.title("Narrowkey approvals")
        typer.echo("  Requests from the terminal and other apps appear here. Ctrl-C to stop.")
        while True:
            msg = request(sock, "next", {})
            if not msg:
                time.sleep(0.5)
                continue
            require("nonce" in msg, "owner_offline")
            view = describe(msg)
            ui.title(view.title)
            typer.echo(view.body)
            while True:
                choice = ui.choose("Decision", ["Deny", view.accept, "Show details"])
                if choice != 2:
                    break
                typer.echo(view.details)
            allow = choice == 1
            answer = {"nonce": msg["nonce"], "request_id": msg["request_id"], "allow": allow}
            if allow and msg.get("versions_required"):
                answer["versions"] = {
                    a: typer.prompt(f"  {a} ({label})")
                    for a, label in msg["versions_required"].items()
                }
            if not request(sock, "answer", answer).get("recorded"):
                typer.echo("  The request expired before your decision.")


def login():
    interactive()
    info, _ = ensure_service()
    require(info.get("profile") and info.get("home"), "run_setup_first")
    who = sign_in(info["profile"], info["home"], info.get("private", False))
    summary(who, info["home"])
    typer.echo(f"\n  {TRUST_NOTE}")
