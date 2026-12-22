"""One decision summary for desktop and terminal owners. No authority comes from this view."""

import json
import re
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
    return "Custom rules"


@dataclass
class Decision:
    """Rows hold (label, value). A list value is one permission in parts."""

    title: str
    accept: str
    headline: str
    rows: list
    notes: list
    details: str

    @property
    def body(self):
        """Plain text for approval forms in clients."""
        lines = []
        for key, value in self.rows:
            text = ", ".join(value) if isinstance(value, list) else value
            if text is None:
                lines.append(key)
            elif key is None:
                lines.append(f"  {text}")
            else:
                lines.append(f"{key:<{WIDTH}}{text}".rstrip())
        return "\n\n".join(p for p in [self.headline, "\n".join(lines), *self.notes] if p)

    @property
    def table(self):
        """Rows for the terminal. A lone permission gets one line for each part."""
        rows = []
        group = ""
        alone = sum(isinstance(value, list) for _, value in self.rows) == 1
        for key, value in self.rows:
            if value is None:
                group = key
                continue
            text = ("\n" if alone else ", ").join(value) if isinstance(value, list) else value
            rows.append((group if key is None else key, text))
            group = ""
        return rows


WIDTH = 11
MARKS = {"allow": "Automatic", "ask": "Ask", "deny": "Blocked"}


def human(action):
    """s3:ListAllMyBuckets -> List all my buckets."""
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", action.split(":", 1)[-1]).split()
    if not words:
        return literal(action)
    return literal(" ".join([words[0], *(w if w.isupper() else w.lower() for w in words[1:])]))


def action_name(st):
    return "List folders" if st.get("delimiter") else human(st["actions"][0])


def duration(seconds):
    return f"{seconds} seconds" if seconds < 120 else f"{seconds // 60} minutes"


def access(st):
    """One permission in parts: action, targets, region and any folder limit."""
    targets = [*st.get("resources", []), *st.get("generated_resources", [])]
    shown = [("all resources" if arn == "*" else literal(arn)) for arn in targets or ["*"]]
    parts = [literal(st["actions"][0]), ", ".join(shown), literal(st["region"])]
    if st.get("delimiter") and st.get("subfolders"):
        where = literal(st["prefix"]) if st.get("prefix") else "the bucket"
        parts.append(f"one level at a time, anywhere in {where}")
    elif st.get("delimiter"):
        where = f"in {literal(st['prefix'])}" if st.get("prefix") else "at the bucket root"
        parts.append(f"one level {where}")
    elif st.get("prefix"):
        parts.append(f"prefix {literal(st['prefix'])}")
    return parts


def describe(message, inline=False):
    """Lead with the decision. Rows hold only what the person needs to decide."""
    op = message.get("operation")
    request = message.get("request", {})
    task = message.get("task", {})
    identity = message.get("principal")
    headline = ""
    rows = []
    notes = []

    def add(key, value, raw=False):
        rows.append((key, value if raw else literal(value)))

    def account():
        if identity:
            add("Account", f"{literal(identity['Account'])} / {literal(role(identity))}", True)

    def scope(statements, label="Access", decisions=None):
        # Name what happens to each permission, unless the owner decides all of them.
        marks = None
        if decisions and set(decisions) != {"ask"}:
            marks = [MARKS[d] for d in decisions]
        for i, st in enumerate(statements):
            add(marks[i] if marks else label if i == 0 else "", access(st), True)
            if st.get("generated_resources"):
                notes.append("Repeated creation can incur costs and persist after expiry.")

    if op == "policy":
        title, accept = (
            ("Replace access rules?", "Apply changes")
            if message.get("current_policy")
            else ("Set up access?", "Save rules")
        )
        account()
        add("Decisions", policy_mode(request))
        if request.get("regions"):
            add("Automatic in", ", ".join(request["regions"]))
        d = request["defaults"]
        add("Limits", f"{d.get('max_grants', 6)} grants, {d.get('max_resources', 4)} resources")
        add(
            "Time",
            f"{d.get('max_task_duration', '1h')} per task, "
            f"{d.get('max_grant_duration', '5m')} per grant",
        )
        if d.get("allow_model_reads"):
            notes.append("Approved object contents can be sent to the model.")
        for name in request.get("ceiling", []):
            scope(request["permissions"][name], literal(f"Set {name}"[: WIDTH - 1]))
        for rule in request.get("rules", []):
            target = (
                literal(rule["permissions"]) if "permissions" in rule else ", ".join(access(rule))
            )
            add("Rule", f"{literal(rule['decision'])}: {target}", True)
        if message.get("current_policy"):
            notes.append("These rules replace the current policy. Check removed restrictions.")
    elif op == "task":
        title, accept = "New task", "Approve"
        headline = literal(task["goal"])
        account()
        scope(task["scope"]["statements"], decisions=message.get("decisions"))
        add("Until", when(task["deadline"]))
    elif op == "grant":
        title, accept = "Access request", "Approve"
        statements = request.get("statements", [request])
        blocked = {it["index"] for it in message.get("blocking", [])}
        if len(statements) == 1:
            headline = action_name(statements[0])
            scope(statements)
        else:
            names = list(dict.fromkeys(action_name(st) for st in statements))
            # Clients that fold the form show only the headline: name the actions there.
            headline = ", ".join(names) if inline else f"{len(statements)} permissions"
            for label, wanted in (("Needs approval", True), ("Already allowed", False)):
                group = [st for i, st in enumerate(statements) if (i in blocked) == wanted]
                if group:
                    rows.append((label, None))
                    rows.extend((None, access(st)) for st in group)
        add("Reason", request["justification"])
        if task:
            add("Task", task["goal"])
        add("Duration", duration(request["seconds"]))
    elif op == "unlock":
        full = request.get("full")
        title, accept = (
            ("Full AWS access", "Allow full access")
            if full
            else ("Preapprove access", "Preapprove")
        )
        if task:
            headline = literal(task["goal"])
        account()
        add("For", message["audience"])
        add("Until", when(request["expires"]))
        if full:
            notes.append(message["full_warning"])
        else:
            scope(request["permissions"])
            notes.append("Covered requests skip approval until then. Denials still apply.")
    elif op == "refresh":
        title, accept = (
            ("Install the new AWS catalog?", "Install")
            if "digest" in request
            else ("Check AWS for updates?", "Download")
        )
        add("Source", request["source"])
        if "changed" in request:
            add("Changed", f"{request['changed']} actions")
            notes.append("Installing closes active tasks and cancels unlocks.")
    elif op == "resume":
        title, accept = "Resume access?", "Resume"
        headline = literal(task.get("goal", "All suspended tasks"))
    elif op == "uninstall":
        title, accept = "Uninstall Narrowkey?", "Uninstall"
        notes.append("Stops the service and removes managed integrations. Audit history is kept.")
    else:
        raise ValueError("Unknown approval type")
    if task.get("destination") == "model":
        notes.append("This sends object contents to the model.")
    if not inline and message.get("pid"):
        source = message.get("client_name")
        add(
            "From",
            f"{literal(source)} (PID {message['pid']})" if source else f"PID {message['pid']}",
            True,
        )
    details = {k: v for k, v in message.items() if k not in {"nonce", "request_id"}}
    text = json.dumps(details, indent=2, ensure_ascii=True)
    return Decision(title, accept, headline, rows, notes, text)
