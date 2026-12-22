"""Readable replies for a person at a terminal. Machines get the same replies as JSON."""

import json
from datetime import datetime

import typer

from . import ui
from .presentation import literal, when

KINDS = {
    "task": "Task",
    "grant": "Access",
    "unlock": "Preapproval",
    "resume": "Resume",
    "refresh": "Catalog update",
    "policy": "Rules",
    "uninstall": "Uninstall",
}
EVENTS = {
    "task": "Task started",
    "close": "Task closed",
    "unlock": "Preapproval started",
    "issued": "Credentials issued",
    "reuse": "Credentials reused",
    "delivery": "Credentials delivered",
    "model_read": "Object sent to model",
}


def kind(value):
    return KINDS.get(value) or literal(value).capitalize()


def clock(value, date=False):
    """Local time."""
    text = "%d %b %H:%M:%S" if date else "%H:%M:%S"
    return datetime.fromisoformat(value).astimezone().strftime(text)


def target(arn):
    """The part of an ARN that names the resource."""
    return "all resources" if arn == "*" else literal(arn.split(":", 5)[-1])


def permissions(statements):
    """Table cells (access, region) for each permission. No statements means full access."""
    if not statements:
        return [(["Full AWS access"], "Any region")]
    return [
        (
            [literal(st["actions"][0]), *(target(arn) for arn in st.get("resources") or ["*"])],
            literal(st["region"]),
        )
        for st in statements
    ]


def task(reply):
    ui.title(literal(reply["goal"]))
    ui.facts(
        [
            ("State", literal(reply["state"]).capitalize()),
            ("Until", when(reply["deadline"])),
            ("Grants", f"{reply['used_grants']} of {reply['max_grants']}"),
            ("Resources", f"{reply['used_resources']} of {reply['max_resources']}"),
        ]
    )
    ui.gap()
    ui.table(["Access", "Region"], permissions(reply["scope"]["statements"]))


def grants(reply):
    rows = []
    for grant in reply["grants"]:
        # The ID stays on one line for copying, so the region goes under the access.
        first = [literal(grant["grant_id"]), clock(grant["expires"])]
        for access, region in permissions(grant.get("statements")):
            rows.append([*first, [*access, region]])
            first = ["", ""]
    if not rows:
        ui.say("This task has no active grants.")
        return
    ui.gap()
    ui.table(["Grant", "Until", "Access"], rows)


def events(entries):
    """Table rows of an audit log. The permissions of a grant move to the event that issued it."""
    today = datetime.now().astimezone().date()
    date = any(datetime.fromisoformat(e["time"]).astimezone().date() != today for e in entries)
    kinds = {e["request_id"]: e["kind"] for e in entries if "kind" in e and "request_id" in e}
    issued = {e["grant_id"] for e in entries if e["event"] == "issued"}
    reserved = {e["grant_id"]: e for e in entries if e["event"] == "reserve"}
    for e in entries:
        name = e["event"]
        cells: list = [("", "")]
        if name == "reserve":
            if e["grant_id"] in issued:
                continue
            text = "Credentials not issued"
            cells = permissions(e["statements"])
        elif name in ("prompt", "approve"):
            text = f"{kind(e['kind'])} {'requested' if name == 'prompt' else 'approved'}"
        elif name in ("denied", "cancelled"):
            text = f"{kind(kinds.get(e.get('request_id'), 'request'))} {name}"
        else:
            text = EVENTS.get(name) or literal(name).replace("_", " ").capitalize()
        if name == "issued" and e["grant_id"] in reserved:
            cells = permissions(reserved[e["grant_id"]]["statements"])
        first = [clock(e["time"], date), text]
        for access, region in cells:
            yield [*first, access, region]
            first = ["", ""]


def audit(reply):
    if not reply["events"]:
        ui.say("This task has no history.")
        return
    ui.gap()
    ui.table(["Time", "Event", "Access", "Region"], list(events(reply["events"])))


def request(reply):
    """The state of one request, then what to do with its result."""
    name = kind(reply["kind"])
    if reply["status"] == "pending":
        ui.warn(f"{name} request waits for a decision")
        return
    ui.done(f"{name} approved")
    result = reply.get("result", {})
    rows = [("Task", literal(result["task_id"]))] if "task_id" in result else []
    if "grant_id" in result:
        rows += [("Grant", literal(result["grant_id"])), ("Until", clock(result["expires"]))]
    if rows:
        ui.facts(rows)
    if "run" in result:
        ui.gap()
        # One unbroken line, so that it can be copied.
        ui.command(f"{result['run']} COMMAND")


def stopped(text):
    """Credentials that a process already has outlive a lock, a logout or a closed task."""

    def view(reply):
        ui.done(text)
        end = datetime.fromisoformat(reply["last_possible_expiry"])
        if end > datetime.now(end.tzinfo):
            ui.warn(f"Credentials already in use can work until {clock(end.isoformat())}.")

    return view


def policy(reply):
    typer.echo(json.dumps(reply, indent=2))
