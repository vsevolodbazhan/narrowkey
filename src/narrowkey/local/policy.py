"""The immutable owner ceiling, independent task bounds and per-statement decisions."""

import re
from dataclasses import replace

from .iam import DECISIONS, parse_all, regions
from .schema import checked, fields, number, require, seconds, strings


def strictest(values):
    return max(values, key=DECISIONS.index)


def contained(scope, st):
    return any(bound.covers(st) for bound in scope)


class Policy:
    def __init__(self, data):
        fields(
            checked(data),
            "version account sts_region scope_source defaults",
            "regions ceiling permissions rules reviewer",
        )
        self.raw = data
        self.account = data["account"]
        require(data["version"] == 2 and re.fullmatch("[0-9]{12}", self.account))
        self.home = data["sts_region"]
        require(self.home in regions(), detail=f"unknown region {self.home}")
        self.partition = regions()[self.home]
        # Requests may use any region in the partition. The user sees the region in each
        # decision and AWS enforces it per statement. A region list limits only decisions
        # that Narrowkey makes without asking: rules and the AI reviewer.
        every = {r for r, p in regions().items() if p == self.partition}
        self.regions = set(strings(data["regions"])) if "regions" in data else every
        require(self.regions <= every, detail="regions must share the partition of sts_region")
        d = data["defaults"]
        fields(
            d,
            "decision",
            "max_grants max_resources max_grant_duration max_task_duration "
            "manual_fallback allow_model_reads",
        )
        self.default = d["decision"]
        require(self.default in DECISIONS)
        self.grants = number(d.get("max_grants", 6))
        self.resources = number(d.get("max_resources", 4))
        self.duration = seconds(d.get("max_task_duration", "1h"), 86400)
        self.ttl = seconds(d.get("max_grant_duration", "5m"), 300)
        self.model = d.get("allow_model_reads", False)
        self.fallback = d.get("manual_fallback", False)
        require(type(self.model) is bool and type(self.fallback) is bool)
        self.manual = data["scope_source"] == "task"
        self.sets = {}
        self.ceiling = ()
        if self.manual:
            require(
                self.default in ("ask", "review", "allow")
                and not {"permissions", "ceiling"}.intersection(data)
            )
        else:
            require(data["scope_source"] == "policy" and isinstance(data.get("permissions"), dict))
            self.sets = {k: self.expand({"statements": v}) for k, v in data["permissions"].items()}
            self.ceiling = self.expand({"sets": data["ceiling"]})
        self.rules = []
        require(isinstance(data.get("rules", []), list))
        for rule in data.get("rules", []):
            dec = rule["decision"]
            require(dec in DECISIONS and (not self.manual or dec == "deny"))
            if "permissions" in rule:
                fields(rule, "permissions decision")
                group = self.sets[rule["permissions"]]
            else:
                group = self.expand(
                    {"statements": [{k: v for k, v in rule.items() if k != "decision"}]}
                )
            self.rules.extend((s, dec) for s in group)
        self.reviewer = data.get("reviewer")
        if self.reviewer is not None or "review" in [self.default, *(d for _, d in self.rules)]:
            fields(self.reviewer, "provider model")
            require(
                self.reviewer["provider"] == "openrouter"
                and isinstance(self.reviewer["model"], str)
            )

    def expand(self, scope):
        if "sets" in scope:
            fields(scope, "sets")
            result = tuple(s for key in strings(scope["sets"]) for s in self.sets[key])
        else:
            fields(scope, "statements")
            require(isinstance(scope["statements"], list))
            result = parse_all(scope["statements"], self.account)
        require(result and len(result) == len(set(result)), detail="duplicate or empty scope")
        other = sorted({s.region for s in result if regions()[s.region] != self.partition})
        require(not other, detail=f"region {', '.join(other)} belongs to another AWS partition")
        return result

    def inside(self, st):
        return regions()[st.region] == self.partition and (
            self.manual or contained(self.ceiling, st)
        )

    def decide(self, st, preapproved=False):
        if not self.inside(st):
            return "deny"
        parts = [replace(st, resources=(r,)) for r in st.resources] if not st.generated else []
        choices = [st.risk()]
        for part in parts or [st]:
            hits = [d for rule, d in self.rules if rule.covers(part)]
            # A review default sends eligible reads to the reviewer. Risk keeps others at ask.
            # In task mode, allow means: low-risk actions inside the approved task need no one.
            # The risk floor above still sends other actions to the owner or denies them.
            if self.default == "review" or (self.manual and self.default == "allow"):
                fallback = self.default
            else:
                fallback = strictest(["ask", self.default])
            choices.append(strictest(hits) if hits else fallback)
            for rule, d in self.rules:
                if d in ("ask", "deny") and any(
                    rule.overlaps(x) for x in (part, *part.equivalents())
                ):
                    choices.append(d)
        decision = strictest(choices)
        if st.region not in self.regions:
            decision = strictest([decision, "ask"])
        if (
            preapproved
            and decision != "deny"
            and not st.generated
            and "tag" not in st.action.lower()
        ):
            return "allow"
        return decision


def grant_input(data, policy, destination):
    base = "task_id seconds justification evidence"
    fields(
        data,
        base,
        "mode destination region statements actions resources prefix delimiter generated_resources",
    )
    number(data["seconds"], 300)
    require(all(isinstance(data[k], str) for k in ["task_id", "justification", "evidence"]))
    if data.get("mode") == "full":
        fields(data, base + " mode")
        require(destination == "process")
        return ()
    require(
        data.get("mode", "scoped") == "scoped"
        and data.get("destination", destination) == destination
    )
    if "statements" in data:
        fields(data, base + " region statements", "mode destination")
        raw = data["statements"]
        require(isinstance(raw, list))
    else:
        raw = [{k: v for k, v in data.items() if k not in (*base.split(), "mode", "destination")}]
    result = parse_all(raw, policy.account, grant=True)
    require(len(set(result)) == len(result) and data["region"] in {s.region for s in result})
    return result
