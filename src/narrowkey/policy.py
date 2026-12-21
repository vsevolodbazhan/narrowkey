"""Literal S3 scopes and the only IAM policy generator."""

import json
import re
import unicodedata
from typing import Annotated, Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    model_validator,
)

type Action = Literal["read", "list"]
type Decision = Literal["allow", "review", "ask", "deny"]
type Seconds = Annotated[StrictInt, Field(gt=0, le=129600)]
type Text = Annotated[str, Field(min_length=1, pattern=r"\S")]


class Denied(Exception):
    """No credentials may be delivered."""


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Target(Model):
    bucket: str = Field(pattern=r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
    kind: Literal["object", "prefix"]
    path: Text

    @model_validator(mode="after")
    def literal(self) -> Self:
        if (
            ".." in self.bucket
            or re.fullmatch(r"(?:\d+\.){3}\d+", self.bucket)
            or not self.path.strip("/")
            or ".." in self.path.split("/")
            or any(c in "*?$" or unicodedata.category(c) == "Cc" for c in self.path)
            or len(self.path.encode()) > 1024
            or (self.kind == "prefix" and not self.path.endswith("/"))
        ):
            raise ValueError("invalid literal S3 target")
        return self

    def covers(self, other: Target) -> bool:
        return self.bucket == other.bucket and (
            other.path.startswith(self.path)
            if self.kind == "prefix"
            else other.kind == "object" and other.path == self.path
        )


class Scope(Model):
    target: Target
    actions: tuple[Action, ...] = Field(min_length=1, max_length=2)

    @model_validator(mode="after")
    def check_actions(self) -> Self:
        if len(self.actions) != len(set(self.actions)):
            raise ValueError("duplicate action")
        if "list" in self.actions and self.target.kind != "prefix":
            raise ValueError("only prefixes can be listed")
        return self


class Rule(Scope):
    decision: Decision


class Request(Scope):
    seconds: Seconds
    justification: Text
    evidence: Text

    @property
    def scope(self) -> Scope:
        return Scope(target=self.target, actions=self.actions)


class Task(Model):
    id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,128}$")
    user: Text
    agent: Text
    instruction: Text
    scopes: tuple[Scope, ...] = Field(min_length=1)
    deadline: AwareDatetime
    max_grants: Annotated[StrictInt, Field(ge=0)] | None = None
    max_targets: Annotated[StrictInt, Field(ge=0)] | None = None

    @model_validator(mode="after")
    def prefixes(self) -> Self:
        if any(s.target.kind != "prefix" for s in self.scopes):
            raise ValueError("task scopes must be prefixes")
        return self


class LocalPolicy(Model):
    version: Text
    profile: Text
    region: str = Field(pattern=r"^[a-z]{2}-[a-z]+-\d+$")
    seconds: Seconds
    scopes: tuple[Scope, ...] = Field(min_length=1)


class Policy(Model):
    version: Text
    local: LocalPolicy
    rules: tuple[Rule, ...]
    reviewer_model: Text | None = None
    trail_profile: Text | None = None
    # Keep existing event declarations valid without requiring either one.
    sts_management_events: StrictBool | None = None
    s3_data_events: StrictBool | None = None

    @property
    def can_reconcile(self) -> bool:
        return self.trail_profile is not None and self.sts_management_events is not False


def covered(scopes: tuple[Scope, ...], scope: Scope) -> bool:
    return all(
        any(action in s.actions and s.target.covers(scope.target) for s in scopes)
        for action in scope.actions
    )


def decide(task: Task, policy: Policy, scope: Scope) -> Decision:
    if not covered(task.scopes, scope) or not covered(policy.local.scopes, scope):
        raise Denied
    if not covered(policy.rules, scope):
        raise Denied
    actions = set(scope.actions)
    if "list" in actions:
        actions.add("read")
    decisions = [
        rule.decision
        for rule in policy.rules
        if actions.intersection(rule.actions)
        and (rule.target.covers(scope.target) or scope.target.covers(rule.target))
    ]
    result = max(decisions, key=("allow", "review", "ask", "deny").index)
    if result == "deny":
        raise Denied
    return result


def iam(scopes: tuple[Scope, ...], *, parent: bool = False) -> str:
    statements = []
    for scope in scopes:
        t = scope.target
        arn = f"arn:aws:s3:::{t.bucket}"
        key = t.path + ("*" if t.kind == "prefix" else "")
        effect = "Deny" if isinstance(scope, Rule) and scope.decision == "deny" else "Allow"
        if "read" in scope.actions:
            statements.append(
                {"Effect": effect, "Action": "s3:GetObject", "Resource": f"{arn}/{key}"}
            )
        if "list" in scope.actions:
            statements.append(
                {
                    "Effect": effect,
                    "Action": "s3:ListBucket",
                    "Resource": arn,
                    "Condition": {"StringLike": {"s3:prefix": key}},
                }
            )
    if not statements:
        raise Denied
    if parent:
        statements.append(
            {"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"}
        )
    doc = json.dumps({"Version": "2012-10-17", "Statement": statements}, separators=(",", ":"))
    if len(doc) > 2048:
        raise Denied
    return doc


def task_policy(task: Task, policy: Policy) -> str:
    """Intersect current coverage with the immutable task, including explicit subpath denies."""
    scopes: dict[tuple[Target, bool], set[Action]] = {}
    for original in task.scopes:
        for rule in policy.rules:
            if rule.target.covers(original.target):
                target = original.target
            elif original.target.covers(rule.target):
                target = rule.target
            else:
                continue
            actions = set(original.actions).intersection(rule.actions)
            if actions:
                scopes.setdefault((target, rule.decision == "deny"), set()).update(actions)
    return iam(
        tuple(
            Rule(target=t, actions=tuple(sorted(actions)), decision="deny" if deny else "allow")
            for (t, deny), actions in scopes.items()
        ),
        parent=True,
    )
