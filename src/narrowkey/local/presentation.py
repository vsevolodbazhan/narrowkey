"""One decision summary for desktop and terminal owners. No authority comes from this view."""

import json
from dataclasses import dataclass
from datetime import datetime


def literal(value):
    # Preserve the meaning of untrusted text without terminal escapes or forged rows.
    return json.dumps(str(value), ensure_ascii=True)[1:-1]


def role(identity):
    arn = identity["Arn"]
    resource = arn.split(":", 5)[-1]
    if resource.startswith("assumed-role/"):
        return resource.split("/", 2)[1]
    return resource.removeprefix("user/")


def when(value):
    return datetime.fromisoformat(value).strftime("%d %b %H:%M UTC")


def policy_mode(policy):
    if policy.get("scope_source") == "task":
        return "Ask me each time"
    if policy.get("reviewer"):
        return "AI review with " + literal(policy["reviewer"]["model"])
    return "Custom rules"


@dataclass
class Decision:
    title: str
    accept: str
    body: str
    details: str


def describe(message):
    op = message.get("operation")
    request = message.get("request", {})
    task = message.get("task", {})
    identity = message.get("confirm_identity") or message.get("principal")
    rows = []
    notes = []

    def add(key, value):
        rows.append(f"{key}    {literal(value)}")

    def scope(statements):
        for st in statements:
            add(st["actions"][0], st["region"])
            targets = [*st["resources"], *st.get("generated_resources", [])]
            for arn in targets or ["*"]:
                rows.append("    " + ("All resources (*)" if arn == "*" else literal(arn)))
            if st.get("prefix"):
                add("Prefix", st["prefix"])
            if st.get("generated_resources"):
                notes.append("Repeated creation can incur costs and persist after expiry.")

    if message.get("client_name"):
        add("Client (reported)", message["client_name"])
    if identity:
        add("AWS account", identity["Account"])
        add("Role" if ":assumed-role/" in identity["Arn"] else "Identity", role(identity))
    if op == "login":
        add("Profile", request["profile"])
        add("Region", request["home"])
        if "confirm_identity" in message:
            title, accept = "Use this AWS identity?", "Connect"
            notes.append("Check which other systems trust this identity.")
        else:
            title, accept = "Sign in to AWS?", "Sign in"
            notes.append("Narrowkey will ask you to confirm the account next.")
        if message.get("principal"):
            notes.append("Changing the login closes existing tasks.")
    elif op == "policy":
        title, accept = (
            ("Replace access rules?", "Apply changes")
            if message.get("current_policy")
            else ("Set up access?", "Save rules")
        )
        add("Approval", policy_mode(request))
        add("Regions", ", ".join(request["regions"]))
        d = request["defaults"]
        add(
            "Task limits", f"{d.get('max_grants', 6)} grants, {d.get('max_resources', 4)} resources"
        )
        add(
            "Time limits",
            f"{d.get('max_task_duration', '1h')} per task, "
            f"{d.get('max_grant_duration', '5m')} per grant",
        )
        if d.get("allow_model_reads"):
            notes.append("Approved object contents can be sent to the model.")
        if request.get("ceiling"):
            add("Allowed sets", ", ".join(request["ceiling"]))
            add("Default", d["decision"])
            for name in request["ceiling"]:
                add("Set", name)
                scope(request["permissions"][name])
        for rule in request.get("rules", []):
            add("Rule", rule["decision"])
            if "permissions" in rule:
                add("Set", rule["permissions"])
            else:
                scope([rule])
        if message.get("current_policy"):
            notes.append(
                "These rules replace the current policy. Check removed restrictions in Details."
            )
    elif op in ("task", "grant", "unlock"):
        if task:
            add("Task", task["goal"])
        if op == "task":
            title, accept = "New task", "Approve task"
            add("Deadline", when(task["deadline"]))
            add("Limits", f"{task['max_grants']} grants, {task['max_resources']} resources")
            add("Approval", policy_mode(message["current_policy"]))
            scope(task["scope"]["statements"])
            notes.append("Approving the task issues no credentials.")
        elif op == "grant":
            title, accept = "Allow this AWS access?", "Approve once"
            add("Reason", request["justification"])
            add("Duration", f"{request['seconds']} seconds")
            triggered = {it["index"] for it in message["blocking"]}
            for i, st in enumerate(request.get("statements", [request])):
                if i in triggered:
                    rows.append("Needs approval")
                scope([st])
            notes.append(
                "The decision covers all permissions shown. Credentials can be copied until expiry."
            )
        else:
            full = request.get("full")
            title, accept = (
                ("Full AWS access", "Allow full access")
                if full
                else ("Preapprove access?", "Preapprove")
            )
            add("Audience", message["audience"])
            add("Until", when(request["expires"]))
            if full:
                notes.append(message["full_warning"])
            else:
                scope(request["permissions"])
                notes.append(
                    "Covered requests skip approval during this window. Denials still apply."
                )
        if task.get("destination") == "model":
            notes.append("This sends object contents to the model.")
        if request.get("evidence"):
            add("Evidence", request["evidence"])
    elif op == "refresh":
        title, accept = (
            ("Install the new AWS catalog?", "Install")
            if "digest" in request
            else ("Check AWS for updates?", "Download")
        )
        add("Source", request["source"])
        if "changed" in request:
            add("Changed actions", request["changed"])
            notes.append("Installing closes active tasks and cancels unlocks.")
    elif op == "resume":
        title, accept = "Resume access?", "Resume"
        add("Task", task.get("goal", "All suspended tasks"))
    elif op == "uninstall":
        title, accept = "Uninstall Narrowkey?", "Uninstall"
        notes.append("Stops the service and removes managed integrations. Audit history is kept.")
    elif op == "rotate":
        title, accept = "Replace your recovery code?", "Replace code"
        notes.append("Only continue if you requested a new code. The old code will stop working.")
    else:
        raise ValueError("Unknown approval type")
    if message.get("reviewer_notice"):
        notes.append(message["reviewer_notice"])
    if message.get("pid"):
        add("Process", message["pid"])
    body = "\n\n".join(["\n".join(rows), *notes])
    details = {k: v for k, v in message.items() if k not in {"nonce", "request_id"}}
    return Decision(title, accept, body, json.dumps(details, indent=2, ensure_ascii=True))
