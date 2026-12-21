"""One authenticated task per private transport. Only the harness binds a channel."""

import hashlib
import logging
import secrets
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Literal

from botocore.exceptions import (
    ClientError,
    ConnectionClosedError,
    ConnectTimeoutError,
    ReadTimeoutError,
)

from narrowkey.aws import Session, derive, now
from narrowkey.policy import (
    Decision,
    Denied,
    LocalPolicy,
    Model,
    Policy,
    Request,
    Task,
    covered,
    decide,
    iam,
    task_policy,
)
from narrowkey.store import Attempt, Store


class StaleDecision(Exception):
    """Review again before reserving capacity."""


class Review(Model):
    task: Task
    request: Request
    prior: tuple[Attempt, ...]
    document: str
    maximum: int
    nonce: str

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.model_dump_json().encode()).hexdigest()


class Verdict(Model):
    digest: str
    decision: Literal["allow", "ask", "deny"]


type Judge = Callable[[Review], Verdict]


class Event(Model):
    description: str
    issuer: str
    arn: str
    failed: bool
    key: str | None = None


def register(store: Store, task: Task, policy: Policy, clock=now) -> None:
    if (task.deadline - clock()).total_seconds() < 1 or any(
        not covered(policy.local.scopes, s) or not covered(policy.rules, s) for s in task.scopes
    ):
        raise Denied
    iam(policy.local.scopes, parent=True)
    task_policy(task, policy)
    store.register(task, policy.local.region)


def check_limits(task: Task, history: tuple[Attempt, ...], request: Request) -> None:
    used = [a for a in history if a.status != "failed"]
    if task.max_grants is not None and len(used) >= task.max_grants:
        raise Denied
    targets = {a.scope.target for a in used} | {request.target}
    if task.max_targets is not None and len(targets) > task.max_targets:
        raise Denied


def authorize(
    decision: Decision, review: Review, reviewer: Judge | None, ask: Judge | None
) -> None:
    binding = review.digest
    if decision == "review" and reviewer:
        verdict = reviewer(review)
        if not verdict or verdict.digest != binding:
            raise Denied
        decision = verdict.decision
    if decision == "ask" and ask:
        verdict = ask(review)
        if not verdict or verdict.digest != binding:
            raise Denied
        decision = verdict.decision
    if decision != "allow" or review.digest != binding:
        raise Denied


class Broker:
    def __init__(
        self,
        store: Store,
        task_id: str,
        agent: str,
        policy: Callable[[], Policy],
        login: Callable[[LocalPolicy], Session],
        *,
        reviewer: Judge | None = None,
        ask: Judge | None = None,
        recover: Callable[[Task, str], None] | None = None,
        clock=now,
    ):
        self.store = store
        self.task, self.region = store.task(task_id)
        if self.task.agent != agent:
            raise Denied
        self.policy = policy
        self.login = login
        self.reviewer = reviewer
        self.ask = ask
        self.recover = recover
        self.clock = clock
        self.local: Session | None = None
        self.parent: Session | None = None
        self.applied: Policy | None = None

    def _remaining(self) -> int:
        with self.store.transaction() as db:
            return self.store.active(db, self.task, self.clock())

    def _parents(self, policy: Policy, maximum: int) -> Session:
        remaining = self._remaining()
        needed = min(maximum, remaining)
        if (
            not self.local
            or self.local.left(self.clock()) < needed
            or not self.applied
            or self.applied.local != policy.local
        ):
            local = self.login(policy.local)
            if local.layers != 1 or local.arn != self.task.user:
                raise Denied
            self.local = local
            self.parent = None
        remaining = self._remaining()
        needed = min(maximum, remaining)
        if self.local.left(self.clock()) < needed:
            raise Denied
        if not self.parent or self.parent.left(self.clock()) < needed or self.applied != policy:
            document = task_policy(self.task, policy)
            self.parent = derive(
                self.local,
                self.region,
                document,
                remaining,
                clock=self.clock,
                deadline=self.task.deadline,
            )
            self.applied = policy
        return self.parent

    def issue(self, request: Request) -> Session:
        try:
            return self._issue(request)
        except Exception as exc:
            if self.recover and isinstance(
                exc, (ReadTimeoutError, ConnectTimeoutError, ConnectionClosedError, TimeoutError)
            ):
                # Outside the issuance lock. Recovery never delivers credentials or retries STS.
                try:
                    self.recover(self.task, self.region)
                except Exception:
                    logging.getLogger(__name__).warning(
                        "reconciliation failed task=%s", self.task.id
                    )
            logging.getLogger(__name__).warning(
                "denied task=%s scope=%s", self.task.id, request.scope.model_dump_json()
            )
            raise Denied from None

    def _issue(self, request: Request) -> Session:
        task = self.task
        for _ in range(3):  # Bound repeated reviews under continuous policy/history churn.
            self._remaining()
            policy = self.policy()
            if policy.local.region != self.region:
                raise Denied
            decision = decide(task, policy, request.scope)
            history = self.store.history(task, self.clock())
            check_limits(task, history, request)
            review = Review(
                task=task,
                request=request,
                prior=history,
                document=iam((request.scope,)),
                maximum=min(300, request.seconds),
                nonce=secrets.token_hex(16),
            )
            binding = review.digest
            authorize(decision, review, self.reviewer, self.ask)
            with self.store.issuing(task):
                if policy != self.policy() or self.store.history(task, self.clock()) != history:
                    continue
                parent = self._parents(policy, review.maximum)
                try:
                    return self._send(parent, policy, review, decision, binding)
                except StaleDecision:
                    continue
        raise Denied

    def _send(
        self, parent: Session, policy: Policy, review: Review, decision: Decision, binding: str
    ) -> Session:
        task, request = self.task, review.request
        entry: Attempt | None = None

        def reserve(start: datetime, duration: int, document: str) -> str:
            nonlocal entry
            if entry is not None or review.digest != binding or duration > review.maximum:
                raise Denied
            history = self.store.history(task, start)
            with self.store.transaction() as db:
                if history != review.prior or policy != self.policy():
                    raise StaleDecision
                if (
                    decide(task, policy, request.scope) != decision
                    or document != review.document
                    or review.maximum != min(300, request.seconds)
                ):
                    raise Denied
                check_limits(task, history, request)
                if duration > self.store.active(db, task, self.clock()):
                    raise StaleDecision
                entry = Attempt(
                    description=f"task:{task.id}:grant:{len(history) + 1}",
                    issuer=parent.key,
                    scope=request.scope,
                    decision=decision,
                    digest=binding,
                    expires=start + timedelta(seconds=duration),
                )
                db.execute(
                    "INSERT INTO attempts VALUES(?,?,?)",
                    (task.id, entry.description, entry.model_dump_json()),
                )
            return entry.description

        # Commit before I/O. Ambiguous failures remain charged across restarts.
        try:
            session = derive(
                parent,
                self.region,
                review.document,
                review.maximum,
                clock=self.clock,
                deadline=task.deadline,
                reserve=reserve,
            )
        except ClientError as exc:
            status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
            if entry and 400 <= status < 500 and status != 408:
                self.store.resolve(entry, None)
            raise
        if entry is None:
            raise Denied
        self.store.resolve(entry, session.key, session.expires)
        if session.expires <= self.clock():
            raise Denied
        return session


def reconcile(store: Store, task: Task, events: list[Event], at: datetime) -> None:
    with store.issuing(task):
        pending = {
            a.description: a for a in store.history(task, at) if a.status in ("pending", "unknown")
        }
        for event in events:
            attempt = pending.get(event.description)
            if attempt and event.arn == task.user and event.issuer == attempt.issuer:
                if event.failed and not event.key:
                    store.resolve(attempt, None)
                elif not event.failed and event.key:
                    store.resolve(attempt, event.key)
