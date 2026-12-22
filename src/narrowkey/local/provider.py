"""Private login helper. The original AWS profile session stays in this child."""

import json
import re
import subprocess  # nosec B404
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import (
    ClientError,
    LoginError,
    ProfileNotFound,
    SSOError,
    TokenRetrievalError,
)

from narrowkey.local.models import Session

from .iam import Statement, document, regions
from .policy import Policy, contained
from .presentation import role
from .schema import Error, dumps, reply, require

PROBE = dumps(
    {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
)


def clean_env(private=False):
    from .custody import environment

    return {
        "HOME": str(Path.home()),
        **(environment() if private else {}),
        "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
        "AWS_STS_REGIONAL_ENDPOINTS": "regional",
    }


def sdk(parent, region, service="sts"):
    return boto3.Session().client(
        service,
        region_name=region,
        aws_access_key_id=parent.key,
        aws_secret_access_key=parent.secret,
        aws_session_token=parent.token,
        config=Config(
            retries={"total_max_attempts": 1},
            ignore_configured_endpoint_urls=True,
            connect_timeout=5,
            read_timeout=15,
            use_fips_endpoint=False,
            use_dualstack_endpoint=False,
        ),
    )


def identity(parent, region):
    response = sdk(parent, region).get_caller_identity()
    return {k: response[k] for k in ("Arn", "Account", "UserId")}


def scope(parent, home, doc, seconds, deadline):
    require(parent.layers < 3 and seconds <= 300 and (not doc or len(doc) <= 2048))
    start = time.time()
    elapsed = time.monotonic()
    maximum = min(deadline, parent.expires.timestamp())
    duration = min(seconds, int(maximum - time.time() - 5))
    require(duration > 0, "expired")
    args = {"DurationSeconds": duration}
    if doc:
        args["Policy"] = doc
    result = sdk(parent, home).get_scoped_credentials(**args)
    creds = result["Credentials"]
    expires = creds["Expiration"]
    require(
        result["SessionInfo"]["Arn"] == parent.arn
        and result["ScopedPoliciesCount"] == parent.layers + int(bool(doc))
        and max(time.time(), start + time.monotonic() - elapsed)
        < expires.timestamp()
        <= min(maximum, start + duration + 5),
        "invalid_session",
    )
    return Session(
        arn=parent.arn,
        key=creds["AccessKeyId"],
        secret=creds["SecretAccessKey"],
        token=creds["SessionToken"],
        expires=expires,
        layers=result["ScopedPoliciesCount"],
    )


def helper(data):
    home = data["home"]
    require(home in regions() and re.fullmatch(r"[\w.@+=,-]{1,128}", data["profile"]))
    try:
        session = boto3.Session(profile_name=data["profile"])
    except ProfileNotFound:
        raise Error("profile_not_found") from None
    config = session._session.get_scoped_config()
    require(
        ("login_session" in config or "sso_start_url" in config or "sso_session" in config)
        and not set(config).intersection(
            {"credential_process", "role_arn", "aws_access_key_id", "endpoint_url", "services"}
        )
    )

    def load_credentials():
        credentials = boto3.Session(profile_name=data["profile"]).get_credentials()
        require(credentials and credentials.method in ("sso", "login"))
        return credentials, credentials.get_frozen_credentials()

    try:
        provider, frozen = load_credentials()
    except SSOError, LoginError, TokenRetrievalError:
        require(data["op"] == "login" and data.get("browser"), "login_required")
        aws = next(
            (
                path
                for path in ("/usr/local/bin/aws", "/opt/homebrew/bin/aws", "/usr/bin/aws")
                if Path(path).is_file()
            ),
            None,
        )
        if not aws:
            raise Error("aws_cli_required") from None
        command = [aws] if "login_session" in config else [aws, "sso"]
        subprocess.run(  # noqa: S603  # nosec B603
            [*command, "login", "--profile", data["profile"]],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=75,
            check=True,
        )
        provider, frozen = load_credentials()
    expiry = getattr(provider, "_expiry_time", None)
    if not isinstance(expiry, datetime) or not frozen.token:
        raise ValueError("temporary credentials required")
    parent = Session(
        arn="pending",
        key=frozen.access_key,
        secret=frozen.secret_key,
        token=frozen.token,
        expires=expiry,
        layers=0,
    )
    who = identity(parent, home)
    require(not who["Arn"].endswith(":root") and who["Arn"].split(":")[1] == regions()[home])
    parent = parent.model_copy(update={"arn": who["Arn"]})
    if data["op"] == "login":
        try:
            probe = scope(parent, home, PROBE, 60, expiry.timestamp())
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("AccessDenied", "AccessDeniedException"):
                # Send only the fields needed for the owner-facing explanation.
                detail = {
                    "profile": data["profile"],
                    "account": who["Account"],
                    "role": config.get("sso_role_name") or role(who),
                }
                raise Error("scoped_credentials_denied", detail) from None
            raise
        require(identity(probe, home) == who)
        return who
    require(who == data["principal"], "identity_changed")
    policy = Policy(data["policy"])
    require(policy.account == who["Account"] and policy.home == home)
    doc = None
    if data["op"] == "scoped":
        grant = [Statement.parse(s, policy.account, grant=True) for s in data["statements"]]
        task = policy.expand({"statements": data["bounds"]})
        require(
            all(
                policy.inside(s) and contained(task, s) and policy.decide(s) != "deny"
                for s in grant
            )
        )
        doc = document(grant, home)
    else:
        require(data["op"] == "full" and data["unlock"])
    return scope(parent, home, doc, data["seconds"], data["deadline"]).model_dump(mode="json")


def call(**payload):
    # A moved profile lives in Narrowkey's state folder, not in ~/.aws.
    private = payload.pop("private", False)
    result = subprocess.run(  # nosec B603
        [sys.executable, "-I", "-m", "narrowkey.local.provider"],
        env=clean_env(private),
        timeout=90,
        input=dumps(payload),
        capture_output=True,
        text=True,
    )
    require(result.returncode == 0, "provider_failed")
    value = json.loads(result.stdout)
    if "error" in value:
        raise Error(value["error"], value.get("detail"))
    return value


def issue(login, policy, bounds, statements, seconds, deadline, unlock):
    home = policy.home
    session = Session.model_validate(
        call(
            **login,
            op="scoped" if statements else "full",
            policy=policy.raw,
            bounds=[s.wire(True) for s in bounds],
            statements=[s.wire() for s in statements],
            seconds=seconds,
            deadline=deadline,
            unlock=unlock,
        )
    )
    if statements:
        require(session.layers == 1 and all(contained(bounds, s) for s in statements))
        for region in (home, None):
            session = scope(session, home, document(statements, region), seconds, deadline)
    require(session.layers == (3 if statements else 0) and session.arn == login["principal"]["Arn"])
    return session


def credentials(session):
    return {
        "Version": 1,
        "AccessKeyId": session.key,
        "SecretAccessKey": session.secret,
        "SessionToken": session.token,
        "Expiration": session.expires.astimezone(UTC).isoformat(),
    }


def read(session, st):
    bucket, _, key = st.resources[0].split(":", 5)[5].partition("/")
    response = sdk(session, st.region, "s3").get_object(
        Bucket=bucket, Key=key, Range="bytes=0-65535"
    )
    with response["Body"] as body:
        content = body.read(65536)
    total = response.get("ContentRange", "").split("/")[-1]
    return {
        "untrusted": True,
        "data": content.decode("utf8", "replace"),
        "truncated": int(total) > len(content) if total.isdigit() else "unknown",
    }


if __name__ == "__main__":
    try:
        print(dumps(helper(json.load(sys.stdin))))
    except Error as exc:
        print(dumps(reply(exc)))
