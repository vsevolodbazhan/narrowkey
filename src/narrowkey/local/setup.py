"""Development onboarding. Install per-user files only after interactive consent."""

import getpass
import json
import os
import plistlib
import subprocess  # nosec B404
import sys
import time
from pathlib import Path

import typer

from . import ui, wizard
from .broker import WARNING
from .integrations import integrations
from .presentation import describe, literal, policy_mode, role
from .provider import clean_env
from .schema import Error, require
from .transport import STATE, connect, request, rpc, verifier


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


def approve():
    interactive()
    with connect(True) as sock:
        result = request(sock, "pair", {"code": getpass.getpass("Recovery code: ")})
        require(result.get("paired"), result.get("error", "not_paired"))
        print("Owner terminal connected. Leave this terminal open.")
        while True:
            msg = request(sock, "next", {})
            if not msg:
                time.sleep(0.5)
                continue
            require("nonce" in msg, "owner_offline")
            view = describe(msg)
            ui.title(view.title)
            typer.echo(view.body)
            options = ["Cancel", view.accept, "Show details"]
            if msg.get("client_name"):
                options.append("Pair this client and decide inside it")
            while True:
                choice = ui.choose("Decision", options)
                if choice != 2:
                    break
                typer.echo(view.details)
            if choice == 3:
                pairing = {"nonce": msg["nonce"], "request_id": msg["request_id"]}
                if not request(sock, "pair_client", pairing).get("started"):
                    typer.echo("  Pairing expired.")
                    continue
                typer.echo("  Only pair a client you trust. It can answer on your behalf.")
                code = input("  Code shown inside your client (Enter to cancel): ").strip()
                result = request(sock, "pair_client", dict(**pairing, code=code))
                if result.get("matched"):
                    typer.echo("  Code matched. Approval in the client completes pairing.")
                else:
                    typer.echo("  Pairing cancelled. The request was not approved.")
                continue
            allow = choice == 1
            answer = {"nonce": msg["nonce"], "request_id": msg["request_id"], "allow": allow}
            if allow and msg["operation"] == "rotate":
                answer["replacement"] = verifier(ui.recovery_code())
            if allow and msg.get("versions_required"):
                answer["versions"] = {
                    a: input(f"{a} — {label}: ") for a, label in msg["versions_required"].items()
                }
            if allow and (
                (msg["operation"] == "policy" and "reviewer" in msg["request"])
                or ("confirm_identity" in msg and "reviewer" in rpc("policy_show"))
            ):
                print(
                    "OpenRouter receives the task goal, scope, request, prior grants and evidence."
                )
                answer["key"] = getpass.getpass("OpenRouter key (memory only): ")
            if not request(sock, "answer", answer).get("recorded"):
                print("Decision expired.")


def service():
    args = [sys.executable, "-I", "-m", "narrowkey", "serve"]
    if sys.platform == "darwin":
        path = Path.home() / "Library/LaunchAgents/io.narrowkey.broker.plist"
        data = plistlib.dumps(
            {
                "Label": "io.narrowkey.broker",
                "ProgramArguments": args,
                "RunAtLoad": True,
                "KeepAlive": {"SuccessfulExit": False},
                "EnvironmentVariables": clean_env(),
            }
        )
        start = ["/bin/launchctl", "bootstrap", f"gui/{os.getuid()}", str(path)]
    else:
        path = Path.home() / ".config/systemd/user/narrowkey.service"
        command = " ".join(json.dumps(a.replace("%", "%%")) for a in args)
        data = (
            "[Unit]\nDescription=Narrowkey\n[Service]\nExecStart="
            + command
            + "\nRestart=on-failure\n[Install]\nWantedBy=default.target\n"
        ).encode()
        start = ["/usr/bin/systemctl", "--user", "enable", "--now", "narrowkey.service"]
    return path, data, start


def register():
    path, data, start = service()
    if not Path(start[0]).exists() or not typer.confirm(
        "  Start Narrowkey automatically when you sign in?", default=False
    ):
        raise Error("start narrowkey serve in another terminal and repeat setup")
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        with path.open("xb") as file:
            file.write(data)
    require(path.read_bytes() == data, "service_conflict")
    subprocess.run(start, check=True)  # noqa: S603  # nosec B603
    (STATE / "registered").write_text(str(path))
    for _ in range(50):
        try:
            return rpc("status")
        except OSError:
            time.sleep(0.2)
    raise Error("service_unavailable")


def unregister():
    path, data, _ = service()
    record = STATE / "registered"
    if not record.is_file() or record.read_text() != str(path):
        return
    if not path.is_file() or path.read_bytes() != data:
        print("Keeping modified service", path)
        return
    command = (
        ["/bin/launchctl", "bootout", f"gui/{os.getuid()}", str(path)]
        if sys.platform == "darwin"
        else ["/usr/bin/systemctl", "--user", "disable", "--now", "narrowkey.service"]
    )
    subprocess.run(command, check=True)  # noqa: S603  # nosec B603
    path.unlink()
    record.unlink()


def await_result(result):
    while result.get("status") == "pending":
        time.sleep(0.5)
        result = rpc("get_request", request_id=result["request_id"])
    require("error" not in result, result.get("error"))
    return result.get("result", result)


def setup(agent, skip):
    interactive()
    ui.title("Narrowkey setup")
    try:
        info = rpc("status")
    except OSError:
        info = register()
    require(info.get("level") == "Development", "broker_version")
    if info.get("approval_ui") != 2:
        typer.secho("  The running broker uses the old approval screens.", fg="yellow")
        typer.echo("  Restarting signs you out and ends active tasks.")
        if (STATE / "registered").is_file():
            cmd = (
                f"launchctl kickstart -k gui/{os.getuid()}/io.narrowkey.broker"
                if sys.platform == "darwin"
                else "systemctl --user restart narrowkey.service"
            )
            typer.echo(f"  {cmd}")
        else:
            typer.echo("  Stop the old broker, then run narrowkey serve again.")
        raise Error("Restart the broker, then run narrowkey setup again.")
    if not info["enrolled"]:
        typer.echo("  " + WARNING)
        sources = diagnostic()
        if sources["environment"]:
            ui.row("AWS variables", ", ".join(map(literal, sources["environment"])))
        if sources["accessible"]:
            aws = Path.home() / ".aws"
            ui.row(
                "In ~/.aws", ", ".join(str(Path(p).relative_to(aws)) for p in sources["accessible"])
            )
        code = ui.recovery_code()
        with connect(True) as sock:
            result = request(sock, "enrol", {"code": code})
            require(result.get("enrolled"), result.get("error", "enrolment_failed"))
        del code
        ui.done("Recovery code saved")
        info = rpc("status")
    if not info["owner"]:
        typer.echo("  Run narrowkey approve in a separate terminal.")
        input("  Press Enter here once connected. ")
        info = rpc("status")
        require(info["owner"], "owner_offline")
    home = info["home"]
    who = info["principal"]
    if not who:
        profile, suggestion = wizard.profile_choice()
        home = home or wizard.region_choice(suggestion)
        typer.echo("  Confirm sign-in and your AWS identity in the owner terminal.")
        who = await_result(rpc("login", profile=profile, home=home))
    typer.echo()
    ui.row("AWS account", literal(who["Account"]))
    ui.row("Role" if ":assumed-role/" in who["Arn"] else "Identity", literal(role(who)))
    ui.row("Local protection", info["level"])
    ui.row("Approvals", "Paired clients and owner terminal")
    current = rpc("policy_show")
    if not current or current.get("account") != who["Account"]:
        candidate = wizard.proposal(who["Account"], home)
        typer.echo("  Review your access rules in the owner terminal.")
        await_result(rpc("policy_apply", candidate=candidate))
        ui.done("Policy configured")
    else:
        ui.row("Decisions", policy_mode(current))
        ui.row("Regions", ", ".join(current["regions"]))
    if not skip:
        integrations(agent)
    typer.echo()
    ui.done("Setup complete" if not info["locked"] else "Setup complete. Access is locked.")
    typer.echo("  On the first request, choose Pair in the owner terminal.")
    typer.echo("  Enter the code shown in your client, then approve there.")
    typer.echo("  Keep the terminal open for clients without forms and for account changes.")
