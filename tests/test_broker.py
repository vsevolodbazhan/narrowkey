import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier

import pytest
from botocore.exceptions import ReadTimeoutError
from conftest import ARN, MANIFEST, REGION, RUN, allow, request, rule

from narrowkey import aws
from narrowkey.adapters import parse_event
from narrowkey.aws import derive
from narrowkey.broker import Broker, Denied, Event, Verdict, reconcile
from narrowkey.policy import iam, task_policy


def test_discovery_and_independent_decisions(rig):
    rig.rules(rule(decision="review"))
    broker = rig.start()
    seen = []

    def judge(review):
        seen.append(review)
        return allow(review)

    broker.reviewer = judge
    with pytest.raises(Denied):
        broker.issue(request("external/logs/"))
    assert not seen
    assert not rig.history()
    rig.parents()
    for i, req in enumerate([request(), request(MANIFEST), request(RUN, "list")], 1):
        rig.grant(req, i)
        assert broker.issue(req).layers == 3
        assert len(seen[-1].prior) == i - 1
    assert len(seen) == 3
    assert seen[0].request.target.covers(request(MANIFEST).target)
    assert not seen[0].request.target.covers(request("events/run-42/").target)
    assert not seen[1].request.target.covers(request(RUN + "other").target)
    assert all(a.status == "issued" for a in rig.history())


def test_human_escalation_missing_verdict_replay_and_tampering(rig):
    rig.rules(rule(decision="review"))
    broker = rig.start()
    req = request()
    for judge in (
        None,
        lambda r: None,
        lambda r: allow(r.model_copy(update={"document": "changed"})),
        lambda r: allow(r.model_copy(update={"maximum": 400})),
    ):
        broker.reviewer = judge
        with pytest.raises(Denied):
            broker.issue(req)
    broker.reviewer = lambda r: Verdict(digest=r.digest, decision="ask")
    with pytest.raises(Denied):
        broker.issue(req)
    votes = []

    def approve_once(review):
        votes.append(allow(review))
        return votes[0]

    broker.ask = approve_once
    rig.parents()
    rig.grant(req)
    broker.issue(req)
    with pytest.raises(Denied):
        broker.issue(req)
    assert len(votes) == 2
    assert len(rig.history()) == 1


def test_stricter_policy_during_review(rig):
    rig.rules(rule(decision="review"))
    broker = rig.start()

    def change(review):
        rig.rules(rule(), rule(RUN + "hidden/", "ask", ("read",)))
        return allow(review)

    broker.reviewer = change
    with pytest.raises(Denied):
        broker.issue(request(RUN, "list"))
    assert not rig.history()


def test_history_changed_during_review(rig):
    rig.rules(rule(decision="review"))
    broker = rig.start()
    other = rig.bind()
    other.reviewer = allow
    seen = []

    def change(review):
        seen.append(len(review.prior))
        if not review.prior:
            other.issue(request())
        return allow(review)

    broker.reviewer = change
    rig.parents()
    rig.grant(request())
    rig.parents()
    rig.grant(request(MANIFEST), 2)
    broker.issue(request(MANIFEST))
    assert seen == [0, 1]


def test_concurrent_last_grant(rig):
    rig.rules(rule(decision="review"))
    first = rig.start(max_grants=1)
    second = rig.bind()
    barrier = Barrier(2)

    def judge(review):
        barrier.wait(timeout=5)
        return allow(review)

    def attempt(broker):
        broker.reviewer = judge
        try:
            broker.issue(request())
        except Denied:
            return 0
        return 1

    rig.parents()
    rig.grant(request())
    with ThreadPoolExecutor(2) as pool:
        assert sum(pool.map(attempt, [first, second])) == 1
    assert len(rig.history()) == 1


def test_limits_after_expiry_and_restart(rig):
    broker = rig.start(max_grants=4, max_targets=1)
    rig.parents()
    for i, action in enumerate(("list", "read", "read"), 1):
        req = request(RUN, action, 10)
        rig.grant(req, i, 10)
        broker.issue(req)
        rig.at += timedelta(seconds=11)
    assert len(rig.history()) == 3
    with pytest.raises(Denied):
        rig.bind().issue(request(MANIFEST))
    rig.parents()
    rig.grant(request(), 4)
    rig.bind().issue(request())
    with pytest.raises(Denied):
        broker.issue(request())


@pytest.mark.parametrize(
    ("deadline", "requested", "expected"), [(90, 300, 90), (700, 600, 300), (700, 9, 9)]
)
def test_lifetime(rig, deadline, requested, expected):
    broker = rig.start(deadline=rig.at + timedelta(seconds=deadline))
    req = request(seconds=requested)
    rig.parents(task=deadline)
    rig.grant(req, seconds=expected)
    assert broker.issue(req).left(rig.at) == expected
    rig.at += timedelta(seconds=deadline - 0.5)
    with pytest.raises(Denied):
        broker.issue(req)


def test_parent_cap_and_layers(rig):
    parent = rig.root.model_copy(update={"expires": rig.at + timedelta(seconds=42)})
    doc = iam(rig.policy.local.scopes, parent=True)
    rig.response(1, 42, doc)
    assert derive(parent, REGION, doc, 900, clock=lambda: rig.at).left(rig.at) == 42
    with pytest.raises(Denied):
        derive(parent.model_copy(update={"layers": 3}), REGION, doc, 1, clock=lambda: rig.at)
    with pytest.raises(Denied):
        derive(parent, REGION, doc, 1, clock=lambda: parent.expires)


@pytest.mark.parametrize("elapsed", [897, 901])
def test_refresh(rig, elapsed):
    broker = rig.start(max_grants=2)
    rig.parents()
    rig.grant(request())
    broker.issue(request())
    rig.at += timedelta(seconds=elapsed)
    rig.rules(rule(RUN), rule(RUN + "hidden/", "deny", ("read",)))
    assert '"Effect":"Deny"' in task_policy(rig.task, rig.policy)
    rig.parents()
    rig.grant(request(MANIFEST), 2)
    assert broker.issue(request(MANIFEST)).left(rig.at) == 300
    with pytest.raises(Denied):
        broker.issue(request(MANIFEST))
    assert len(rig.history()) == 2
    assert broker.task.deadline == rig.task.deadline


@pytest.mark.parametrize("reason", ["error", "short", "identity", "closed", "expired"])
def test_failed_refresh_never_reserves(rig, reason):
    broker = rig.start()
    rig.parents()
    rig.grant(request())
    broker.issue(request())
    rig.at += timedelta(seconds=897)

    def refresh(_):
        if reason == "error":
            raise RuntimeError
        if reason == "closed":
            rig.store.close(rig.task.id)
        if reason == "expired":
            rig.at = rig.task.deadline
        return rig.root.model_copy(
            update={
                "layers": 1,
                "expires": rig.at + timedelta(seconds=3 if reason == "short" else 900),
                "arn": "other" if reason == "identity" else ARN,
            }
        )

    broker.login = refresh
    with pytest.raises(Denied):
        broker.issue(request())
    assert len(rig.history()) == 1


def test_authentication_and_closure(rig):
    broker = rig.start()
    with pytest.raises(Denied):
        Broker(rig.store, "run", "wrong", broker.policy, broker.login)
    rig.parents()
    rig.grant(request())
    broker.issue(request())
    rig.store.close("run")
    with pytest.raises(Denied):
        rig.bind().issue(request())


def test_packed_overflow_releases_and_consumes(rig):
    broker = rig.start(max_grants=1)
    rig.parents()
    rig.grant(request(), error="PackedPolicyTooLarge")
    with pytest.raises(Denied):
        broker.issue(request())
    rig.grant(request(), 2)
    broker.issue(request())
    assert [a.status for a in rig.history()] == ["failed", "issued"]


@pytest.mark.parametrize(
    "outcome", ["success", "failure", "missing", "late_failure", "late_success"]
)
def test_reconciliation(rig, monkeypatch, outcome):
    broker = rig.start(max_grants=1)
    rig.parents()
    rig.grant(request())
    client = aws.client("sts", REGION, rig.root)
    original = client.get_scoped_credentials

    def timeout(**kwargs):
        result = original(**kwargs)
        if "ScopedSessionDescription" in kwargs:
            raise ReadTimeoutError(endpoint_url="sts")
        return result

    with monkeypatch.context() as patch:
        patch.setattr(client, "get_scoped_credentials", timeout)
        with pytest.raises(Denied):
            broker.issue(request())
    [attempt] = rig.history()
    assert attempt.status == "pending"
    with pytest.raises(Denied):
        rig.bind().issue(request())
    failure = outcome.endswith("failure")
    raw = {
        "eventSource": "sts.amazonaws.com",
        "eventName": "GetScopedCredentials",
        "userIdentity": {"arn": ARN, "accessKeyId": attempt.issuer},
        "requestParameters": {"scopedSessionDescription": attempt.description},
    }
    if failure:
        raw["errorCode"] = "AccessDenied"
    else:
        raw["responseElements"] = {"credentials": {"accessKeyId": "issued-id"}}
    event = parse_event(json.dumps(raw))
    assert isinstance(event, Event)
    for change in ({"issuer": "wrong"}, {"arn": "wrong"}, {"description": "wrong"}):
        reconcile(rig.store, rig.task, [event.model_copy(update=change)], rig.at)
    assert rig.history()[0].status == "pending"
    if outcome.startswith("late") or outcome == "missing":
        rig.at += timedelta(seconds=301)
        assert rig.history()[0].status == "unknown"
    if outcome != "missing":
        reconcile(rig.store, rig.task, [event, event], rig.at)
        reconcile(rig.store, rig.task, [event], rig.at)
    if failure:
        rig.grant(request(), 2)
        broker.issue(request())
        assert len(rig.history()) == 2
    else:
        with pytest.raises(Denied):
            broker.issue(request())
        assert len(rig.history()) == 1
        if outcome != "missing":
            assert rig.history()[0].key == "issued-id"


def test_fractional_deadline_after_slow_task_issuance(rig, monkeypatch):
    broker = rig.start(deadline=rig.at + timedelta(seconds=90.9))
    rig.parents(task=90)
    rig.grant(request(), seconds=89)
    client = aws.client("sts", REGION, rig.root)
    original = client.get_scoped_credentials

    def slow(**kwargs):
        result = original(**kwargs)
        if result["ScopedPoliciesCount"] == 2:
            rig.at += timedelta(seconds=0.2)
        return result

    monkeypatch.setattr(client, "get_scoped_credentials", slow)
    session = broker.issue(request())
    # Stubber's prebuilt response expires 200 ms before the requested 89 seconds.
    assert session.expires == rig.history()[0].expires
    assert (session.expires - rig.at).total_seconds() == 88.8


@pytest.mark.parametrize(
    ("settings", "lookup"),
    [
        ({}, "disabled"),
        ({"sts_management_events": True, "s3_data_events": True}, "disabled"),
        ({"trail_profile": "audit", "sts_management_events": False}, "disabled"),
        ({"trail_profile": "audit"}, "available"),
        ({"trail_profile": "audit"}, "unavailable"),
        ({"trail_profile": "audit", "s3_data_events": False}, "available"),
    ],
)
def test_timeout_recovery_without_retry(rig, monkeypatch, settings, lookup):
    from unittest.mock import Mock

    from narrowkey import adapters

    rig.policy = rig.policy.model_copy(update=settings)
    broker = rig.start(max_grants=1)
    rig.parents()
    rig.grant(request())
    sts = aws.client("sts", REGION, rig.root)
    original = sts.get_scoped_credentials
    trail = Mock()
    if lookup == "unavailable":
        trail.paginate.side_effect = PermissionError

    def timeout(**kwargs):
        result = original(**kwargs)
        if "ScopedSessionDescription" in kwargs:
            [attempt] = rig.history()
            event = {
                "eventName": "GetScopedCredentials",
                "eventSource": "sts.amazonaws.com",
                "requestParameters": {"scopedSessionDescription": attempt.description},
                "userIdentity": {"arn": ARN, "accessKeyId": attempt.issuer},
                "errorCode": "AccessDenied",
            }
            trail.paginate.return_value = [{"Events": [{"CloudTrailEvent": json.dumps(event)}]}]
            raise ReadTimeoutError(endpoint_url="sts")
        return result

    monkeypatch.setattr(sts, "get_scoped_credentials", timeout)
    session = Mock()
    session.return_value.client.return_value.get_paginator.return_value = trail
    monkeypatch.setattr(adapters.boto3, "Session", session)
    broker.recover = lambda task, region: adapters.sync_events(
        rig.store, task, region, rig.policy, broker.clock
    )
    with pytest.raises(Denied):
        broker.issue(request())
    [attempt] = rig.history()
    if lookup == "disabled":
        session.assert_not_called()
    else:
        session.assert_called_once_with(profile_name="audit")
        trail.paginate.assert_called_once_with(
            LookupAttributes=[{"AttributeKey": "AccessKeyId", "AttributeValue": attempt.issuer}]
        )
    if lookup == "available":
        assert attempt.status == "failed"
    else:
        assert attempt.status == "pending"
        rig.at += timedelta(seconds=301)
        with pytest.raises(Denied):
            rig.bind().issue(request())
        assert rig.history()[0].status == "unknown"
