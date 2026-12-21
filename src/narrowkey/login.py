"""Run in a separate trusted process. Only stage-one credentials cross stdout."""

import subprocess  # nosec B404
import sys
from pathlib import Path

import boto3

from narrowkey.aws import Session, derive
from narrowkey.policy import Denied, LocalPolicy, Policy, iam


def login(policy: LocalPolicy) -> Session:
    credentials = boto3.Session(profile_name=policy.profile).get_credentials()
    if not credentials:
        raise Denied
    frozen = credentials.get_frozen_credentials()
    # Botocore exposes the expiration on the refreshable provider, not its snapshot.
    expires = getattr(credentials, "_expiry_time", None)
    if not frozen.token or not expires:
        raise Denied
    parent = Session.model_construct(
        arn="",
        key=frozen.access_key,
        secret=frozen.secret_key,
        token=frozen.token,
        expires=expires,
        layers=0,
    )
    return derive(parent, policy.region, iam(policy.scopes, parent=True), policy.seconds)


def restricted_login(path: Path, expected: LocalPolicy) -> Session:
    # Fixed interpreter and helper module. The policy path is a positional argument.
    result = subprocess.run(  # noqa: S603  # nosec B603
        [sys.executable, "-I", "-m", "narrowkey.login", str(path)],
        check=True,
        capture_output=True,
        timeout=90,
        stdin=subprocess.DEVNULL,
    )
    actual, session = result.stdout.splitlines()
    if LocalPolicy.model_validate_json(actual) != expected:
        raise Denied
    return Session.model_validate_json(session)


if __name__ == "__main__":
    local = Policy.model_validate_json(Path(sys.argv[1]).read_bytes()).local
    scoped = login(local)
    print(local.model_dump_json())
    print(scoped.model_dump_json())
