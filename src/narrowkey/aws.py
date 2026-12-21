"""Regional clients with explicit scoped credentials and no automatic retries."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
from botocore.config import Config
from pydantic import AwareDatetime, Field

from narrowkey.policy import Denied, Model, Text


def now() -> datetime:
    return datetime.now(UTC)


class Session(Model):
    arn: Text
    key: Text
    secret: Text = Field(repr=False)
    token: Text = Field(repr=False)
    expires: AwareDatetime
    layers: int = Field(ge=0, le=3)

    def left(self, at: datetime) -> int:
        return int((self.expires - at).total_seconds())


def client(service: str, region: str, parent: Session) -> Any:
    return boto3.client(
        service,
        region_name=region,
        endpoint_url=f"https://{service}.{region}.amazonaws.com",
        aws_access_key_id=parent.key,
        aws_secret_access_key=parent.secret,
        aws_session_token=parent.token,
        config=Config(
            retries={"total_max_attempts": 1},
            ignore_configured_endpoint_urls=True,
            s3={"addressing_style": "path"},
        ),
    )


def derive(
    parent: Session,
    region: str,
    document: str,
    seconds: int,
    *,
    clock=now,
    deadline: datetime | None = None,
    reserve: Callable[[datetime, int, str], str] | None = None,
) -> Session:
    if parent.layers >= 3 or len(document) > 2048 or seconds < 1:
        raise Denied
    sts = client("sts", region, parent)
    start = clock()
    if deadline is not None:
        seconds = min(seconds, int((deadline - start).total_seconds()))
    duration = min(parent.left(start), seconds)
    if duration < 1:
        raise Denied
    params = {"Policy": document, "DurationSeconds": duration}
    if reserve is not None:
        # A deadline-bound task session may end a fraction of a second early
        # because STS accepts only whole seconds. Never mask a short refresh.
        if duration < seconds and (
            deadline is None or (deadline - parent.expires).total_seconds() >= 1
        ):
            raise Denied
        params["ScopedSessionDescription"] = reserve(start, duration, document)
    result = sts.get_scoped_credentials(**params)
    creds = result["Credentials"]
    arn = result["SessionInfo"]["Arn"]
    if (parent.arn and parent.arn != arn) or result["ScopedPoliciesCount"] != parent.layers + 1:
        raise Denied
    return Session(
        arn=arn,
        key=creds["AccessKeyId"],
        secret=creds["SecretAccessKey"],
        token=creds["SessionToken"],
        layers=result["ScopedPoliciesCount"],
        expires=min(creds["Expiration"], parent.expires, start + timedelta(seconds=duration)),
    )
