"""Development onboarding in one terminal. The broker trusts this terminal's owner socket."""

import os
import plistlib
import subprocess  # nosec B404
import sys
import time
from contextlib import suppress
from datetime import datetime
from pathlib import Path

import typer

from narrowkey import __version__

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
    # Menus redraw in place, so a terminal without cursor movement cannot show them.
    capable = not ui.console().is_dumb_terminal
    require(sys.stdin.isatty() and sys.stdout.isatty() and capable, "terminal_required")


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
    raise Error("service_unavailable", lines[-1][:200] if lines else None)


def ensure_service():
    """Return (status, registered now). Wait for a service that is starting or restarting."""
    try:
        return rpc("status"), False
    except OSError:
        pass
    with ui.working("Starting Narrowkey"):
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
    with ui.working("Restarting Narrowkey"):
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
    ui.say(
        "This stops the service and removes managed MCP entries and skills. "
        "Narrowkey forgets the login and trusted agents. Policy and audit history stay."
    )
    ui.gap()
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
        with ui.working("Checking AWS access"):
            return owner("sign_in", profile=profile, home=home, private=private)["principal"]
    except Error as exc:
        if str(exc) != "login_required":
            raise
    with ui.working(browser(profile)):
        who = owner("sign_in", profile=profile, home=home, browser=True, private=private)
    ui.done("Signed in")
    return who["principal"]


def browser(profile):
    return f"Opening the browser to sign in to {literal(profile)}"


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
            ui.warn(WARNING)
        return False
    if shared_warning(profile):
        return False
    ui.gap()
    ui.say(f"Agents can use the {literal(profile)} profile directly and skip Narrowkey.")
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


def account(who):
    return f"{literal(who['Account'])} / {literal(role(who))}"


def protection():
    return (ui.WARN, "Protection", "Development")


def signed_in(who):
    ui.report([(ui.OK, "AWS account", account(who)), protection()])


def state(info, policy):
    """The three things that setup can change."""
    who = info.get("principal") or info["saved_principal"]
    agents = [integrations.label(n) for n in configured(info.get("clients"))]
    return [
        ("AWS account", account(who)),
        ("Decisions", policy_mode(policy) if policy else "Not set"),
        ("Agents", agents or "None"),
    ]


def overview(info, policy, rows=(), notes=()):
    """Checks for narrowkey status and doctor in a terminal. The verdict comes last."""
    ui.title(f"Narrowkey {__version__}")
    if not (info.get("principal") or info.get("saved_principal")):
        ui.warn("Not set up. Run narrowkey setup.")
        return
    (_, who), (_, mode), (_, agents) = state(info, policy)
    current = info.get("build") == BUILD
    checks = [
        (True, "Service", "Running")
        if current
        else (False, "Service", "Runs another version. Run narrowkey setup."),
        (True, "AWS account", who),
        (True, "Sign-in", "Active")
        if info.get("principal")
        else (False, "Sign-in", "Signed out. Run narrowkey login."),
        (False, "Access", "Locked. Run narrowkey resume --all.")
        if info.get("locked")
        else (True, "Access", "Open"),
        (bool(policy), "Decisions", mode),
        (agents != "None", "Agents", agents),
    ]
    if info.get("owner"):
        checks.append((True, "Terminal", "narrowkey approve is open"))
    ui.report(
        [
            *((ui.OK if good else ui.WARN, label, value) for good, label, value in checks),
            *rows,
            protection(),
        ]
    )
    if notes:
        ui.gap()
    for note in notes:
        ui.warn(note)


def checkup(diagnostic, policy):
    """Human doctor report. Names files and variables, never their values."""
    if diagnostic.get("error") == "broker_offline":
        ui.title(f"Narrowkey {__version__}")
        raise Error("broker_offline")
    tools = len(diagnostic.get("tools") or [])
    rows = [(ui.OK if tools else ui.BAD, "Agent tools", f"{tools} available")]
    if diagnostic.get("environment"):
        rows.append((ui.WARN, "AWS variables", diagnostic["environment"]))
    if diagnostic["accessible"]:
        rows.append(
            (ui.WARN, "Readable files", [integrations.short(p) for p in diagnostic["accessible"]])
        )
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
            "Which agents should use Narrowkey?",
            [integrations.label(n) for n in names],
            label="Agents",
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
        rows = []
        for name in selected:
            if name in MANUAL:
                where = f"{LABELS[name]} settings, by hand"
            elif name in plans:
                where = [integrations.short(p) for p in plans[name]]
            else:
                where = integrations.short(integrations.paths(name)[0])
            rows.append((integrations.label(name), where))
        ui.gap()
        ui.facts(rows)
        ui.gap()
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
            ui.command(f"  {integrations.manual_command(name)}")
    if plans:
        try:
            with ui.working("Checking the Narrowkey tools"):
                integrations.check()
        except Error, OSError:
            ui.warn("Could not reach the Narrowkey tools. Run narrowkey doctor.")
        names = list(dict.fromkeys(LABELS[integrations.kind(n)] for n in plans))
        joined = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
        ui.warn(f"Restart {joined} to load Narrowkey.")


def finish(selected):
    ui.gap()
    ui.done("Setup complete")
    where = "You approve in the conversation" if selected else "Approve with narrowkey approve"
    ui.say(f"  Ask an agent to do something on AWS. {where}.")
    ui.gap()


def first_run(agent, skip, registered):
    if custody.moved():
        change_profile(rpc("status"), {})
    else:
        profile, home = choose_profile()
        who = sign_in(profile, home)
        signed_in(who)
        offer_move(profile, home)
        decisions(who["Account"], home)
    selected, plans = ([], {}) if skip else agents([], agent)
    if registered:
        ui.done("Narrowkey starts when you sign in")
    connected(selected, plans)
    finish(selected)


def change_profile(info, policy):
    with custody.replacing():
        switch_profile(info, policy, *choose_profile())


def switch_profile(info, policy, profile, region):
    # Validate without committing a new broker login or invalidating active tasks.
    try:
        with ui.working("Checking AWS access"):
            new = provider.call(op="login", profile=profile, home=region)
    except Error as exc:
        if str(exc) != "login_required":
            raise
        with ui.working(browser(profile)):
            new = provider.call(op="login", profile=profile, home=region, browser=True)
    signed_in(new)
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
    if previous and previous["profile"] != profile:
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


def change_agents(current, agent=None, extra=()):
    selected, plans = agents(current, agent, extra)
    if plans or any(n in MANUAL for n in selected if n not in current):
        connected(selected, plans)
    return selected


def rerun(info, policy, agent, skip):
    replaced = False
    try:
        sign_in(info["profile"], info["home"], info.get("private", False))
    except Error as exc:
        if str(exc) != "profile_not_found":
            raise
        # The saved profile is gone from ~/.aws/config: choose another one instead of failing.
        ui.warn(f"The {literal(info['profile'])} profile is no longer in ~/.aws/config.")
        change_profile(info, policy)
        replaced = True
    else:
        if info.get("private"):
            offer_cache_migration()
        else:
            offer_move(info["profile"], info["home"], quiet=True)
    current = configured(info.get("clients"))
    fresh = [] if agent or skip else unconnected(current)
    if fresh:
        # A new agent config would otherwise stay hidden behind the Agents row.
        ui.warn(f"Not connected yet: {', '.join(integrations.label(n) for n in fresh)}")
        selected = change_agents(current, extra=fresh)
        skipped([n for n in fresh if n not in selected])
    elif agent:
        change_agents(current, agent)
    elif not (skip or replaced):
        settings()
    info = rpc("status")
    ui.gap()
    ui.facts(state(info, safe_policy()))
    finish(configured(info.get("clients")))


def settings():
    """The current setup is the menu. It starts on Done, so Enter alone changes nothing."""
    while True:
        info, policy = rpc("status"), safe_policy()
        rows = state(info, policy)
        choice, _ = ui.menu([*rows, ("Done", "")], start=len(rows))
        if choice == 0:
            change_profile(info, policy)
        elif choice == 1:
            who = info.get("principal") or info["saved_principal"]
            decisions(who["Account"], info["home"])
        elif choice == 2:
            change_agents(configured(info.get("clients")))
        else:
            return


def setup(agent, skip):
    interactive()
    ui.title(f"Narrowkey {__version__}")
    info, registered = ensure_service()
    if info.get("build") != BUILD:
        if not ui.confirm("Restart Narrowkey to use the new version? Active tasks end.", True):
            raise Error("restart_declined")
        info = restart()
        ui.done("Narrowkey restarted")
    policy = safe_policy()
    if info.get("saved_principal") and info.get("profile") and policy:
        rerun(info, policy, agent, skip)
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
        ui.gap()
        ui.say("Stopped. Pending requests were declined.")


def decide():
    interactive()
    with connect(True) as sock:
        result = request(sock, "pair", {})
        require(result.get("paired"), result.get("error", "not_paired"))
        ui.title("Narrowkey approvals")
        while True:
            with ui.working("Waiting for requests"):
                while not (msg := request(sock, "next", {})):
                    time.sleep(0.5)
            require("nonce" in msg, "owner_offline")
            view = describe(msg)
            with ui.folding():
                allow = verdict(view, msg)
                answer = {"nonce": msg["nonce"], "request_id": msg["request_id"], "allow": allow}
                if allow and msg.get("versions_required"):
                    answer["versions"] = {
                        a: ui.ask(f"{literal(a)} ({literal(label)}):", default=None)
                        for a, label in msg["versions_required"].items()
                    }
                # The broker decides on time. A late answer never counts.
                recorded = allow is not None and request(sock, "answer", answer).get("recorded")
            if not recorded:
                mark, word = ui.WARN, "Expired"
            else:
                mark, word = (ui.OK, "Approved") if allow else (ui.BAD, "Denied")
            who = msg.get("client_name")
            ui.entry(mark, word, view.headline or view.title, literal(who) if who else "")


def verdict(view, msg):
    """Print the whole request, then ask. Return None if nobody answers in time."""
    ui.title(f"{view.title}: {view.headline}" if view.headline else view.title)
    ui.facts(view.table)
    for note in view.notes:
        ui.gap()
        ui.warn(note)
    # One second more, so that the broker has dropped the request when the menu closes.
    until = datetime.fromisoformat(msg["expires"]).timestamp() + 1
    choices = ["Deny", view.accept, "Show details"]
    while True:
        choice, _ = ui.menu([(c, "") for c in choices], fresh=True, until=until)
        if choice != 2:
            return None if choice is None else choice == 1
        ui.gap()
        ui.say(view.details)


def login():
    interactive()
    info, _ = ensure_service()
    require(info.get("profile") and info.get("home"), "run_setup_first")
    signed_in(sign_in(info["profile"], info["home"], info.get("private", False)))
    ui.warn(TRUST_NOTE)
