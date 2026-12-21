"""Compile a finite set of IAM permissions. Owner prefix filters never become grant wildcards."""

import re
from dataclasses import dataclass, replace
from functools import lru_cache

from botocore.loaders import create_loader
from botocore.regions import EndpointResolver

from narrowkey.policy import Target

from . import catalog as source
from .schema import Error, dumps, fields, require, strings

UNSUPPORTED = "unsupported_scope"
LIST = {"s3:ListBucket", "s3:ListBucketVersions"}
READ = {"s3:GetObject", "s3:GetObjectVersion"}
GROUP = "logs:FilterLogEvents"
EXCLUDED = {"memorydb", "quick", "quicksight", "cloudsearch"}
DECISIONS = ("allow", "review", "ask", "deny")
BLOCK = {
    "iam:PassRole",
    "iam:CreateAccessKey",
    "sts:GetScopedCredentials",
    "ssm:SendCommand",
    "ssm:StartSession",
    "ecs:ExecuteCommand",
    "ec2-instance-connect:SendSSHPublicKey",
    "lambda:UpdateFunctionCode",
    "codebuild:StartBuild",
    "batch:SubmitJob",
    "glue:StartJobRun",
    "ec2:RunInstances",
    "lambda:CreateFunction",
    "lambda:UpdateFunctionConfiguration",
    "ecs:RunTask",
    "ecr:GetAuthorizationToken",
    "ecr-public:GetAuthorizationToken",
    "codeartifact:GetAuthorizationToken",
    "sts:GetServiceBearerToken",
    "redshift:GetClusterCredentials",
    "redshift:GetClusterCredentialsWithIAM",
    "iam:CreateServiceSpecificCredential",
    "iam:ResetServiceSpecificCredential",
    "iam:CreateLoginProfile",
    "iam:UploadSSHPublicKey",
    "iam:UploadSigningCertificate",
    "iam:CreateServiceLinkedRole",
    "s3:GetDataAccess",
    "s3express:CreateSession",
    "lambda:PublishLayerVersion",
    "ssm:StartAutomationExecution",
    "ssm:CreateAssociation",
    "ecs:RegisterTaskDefinition",
    "glue:UpdateJob",
    "codebuild:UpdateProject",
    "states:UpdateStateMachine",
    "ec2:ModifyInstanceAttribute",
    "ec2:CreateFleet",
    "ec2:RequestSpotInstances",
    "cloudformation:CreateStack",
    "cloudformation:UpdateStack",
    "cloudformation:ExecuteChangeSet",
    "sagemaker:CreatePresignedDomainUrl",
    "sagemaker:CreatePresignedNotebookInstanceUrl",
    "sso:GetRoleCredentials",
    "cognito-identity:GetOpenIdToken",
    "cognito-identity:GetOpenIdTokenForDeveloperIdentity",
    "ec2-instance-connect:SendSerialConsoleSSHPublicKey",
    "iam:UpdateLoginProfile",
}
SENSITIVE = {
    "ssm:GetParameter",
    "ssm:GetParameters",
    "ssm:GetParametersByPath",
    "lambda:GetFunction",
    "lambda:GetFunctionConfiguration",
    "kms:Decrypt",
    "kms:GenerateDataKey",
    "rds-db:connect",
    "lambda:InvokeFunction",
    "states:StartExecution",
    # AWS calls these Read, but they return secret values or connection passwords.
    "ssm:GetParameterHistory",
    "glue:GetConnection",
    "glue:GetConnections",
    "ec2:GetConsoleOutput",
    # Environment variables in these configurations often hold secrets.
    "ecs:DescribeTaskDefinition",
    "codebuild:BatchGetProjects",
    "batch:DescribeJobDefinitions",
    "glue:GetJob",
    "glue:GetJobs",
    "elasticbeanstalk:DescribeConfigurationSettings",
    "amplify:GetApp",
    "codepipeline:GetPipeline",
    # Source code, templates and images, which often contain secrets.
    "codecommit:GetFile",
    "codecommit:GetBlob",
    "codecommit:GetFolder",
    "cloudformation:GetTemplate",
    "ecr:BatchGetImage",
    "ecr:GetDownloadUrlForLayer",
    "lambda:GetLayerVersion",
    # A receive hides the message from other consumers until its visibility timeout.
    "sqs:ReceiveMessage",
}
VARIABLE = re.compile(r"\$\{([^}]+)\}")


@lru_cache
def catalog():
    path = source.ACTIVE if source.ACTIVE.exists() else source.BASELINE
    return source.inspect_snapshot(path.read_bytes())


@lru_cache
def regions():
    """Region to partition, from botocore's bundled data.

    Do not use a botocore session here: it reads AWS_PROFILE and AWS_DEFAULT_PROFILE and
    fails with ProfileNotFound when they name a profile that no longer exists.
    """
    resolver = EndpointResolver(create_loader().load_data("endpoints"))
    return {
        r: part
        for part in resolver.get_available_partitions()
        for r in resolver.get_available_endpoints("sts", part)
    }


def matches(template, arn, region, account):
    pieces = VARIABLE.split(template)
    expr = re.escape(pieces[0])
    for i in range(1, len(pieces), 2):
        name = pieces[i]
        fixed = {
            "Partition": regions()[region],
            "Region": region,
            "Account": account,
            "AccountId": account,
        }
        if name in fixed:
            expr += re.escape(fixed[name])
        elif name == "TableName" and ":dynamodb:" in template:
            expr += r"[A-Za-z0-9_.-]+"
        elif name in ("LogGroupName", "LogStreamName"):
            expr += r"[^:]+"
        elif name == "BucketName":
            expr += r"[a-z0-9.-]{3,63}"
        else:
            expr += r"[^:/]+" if i < len(pieces) - 2 else r".+"
        expr += re.escape(pieces[i + 1])
    return re.fullmatch(expr, arn) is not None


def encompasses(bound, target):
    return bound == target or (bound.endswith("*") and target.startswith(bound[:-1]))


@dataclass(frozen=True, order=True)
class Statement:
    region: str
    action: str
    resources: tuple[str, ...]
    prefix: str = ""
    generated: tuple[str, ...] = ()
    # One folder level: AWS accepts only requests with delimiter "/" and exactly this prefix.
    folders: bool = False
    # Task scopes only: one-level listings at the prefix and in every folder below it.
    subfolders: bool = False

    @classmethod
    def parse(cls, raw, account, *, grant=False):
        fields(raw, "region actions resources", "prefix delimiter subfolders generated_resources")
        actions = strings(raw["actions"])
        require(len(actions) == 1, detail="use one IAM action per statement")
        action = actions[0]
        region = raw["region"]
        require(region in regions(), UNSUPPORTED, f"unknown region {region}")
        svc = action.partition(":")[0]
        require(
            svc not in EXCLUDED and action in catalog()[1],
            UNSUPPORTED,
            f"unknown or unsupported IAM action {action}",
        )
        if svc in {"iam", "route53", "cloudfront", "organizations"}:
            require(
                region
                == {
                    "aws": "us-east-1",
                    "aws-cn": "cn-northwest-1",
                    "aws-us-gov": "us-gov-west-1",
                }.get(regions()[region]),
                UNSUPPORTED,
            )
        targets = tuple(sorted(strings(raw["resources"], True)))
        generated = (
            tuple(sorted(strings(raw["generated_resources"])))
            if "generated_resources" in raw
            else ()
        )
        prefix = raw.get("prefix", "")
        folders = "delimiter" in raw
        require(
            not folders or (action in LIST and raw["delimiter"] == "/"),
            detail='"delimiter" must be "/" and only list actions such as s3:ListBucket take it',
        )
        subfolders = raw.get("subfolders", False)
        require(
            type(subfolders) is bool and (folders or not subfolders),
            detail='"subfolders": true needs "delimiter": "/"',
        )
        require(
            not (grant and subfolders),
            detail='"subfolders" is only for task scopes; request one level with "prefix"',
        )
        require(
            (("prefix" in raw) or folders) == (action in LIST) and isinstance(prefix, str),
            detail=f'{action} needs "prefix": the folder to list, ending in /. '
            'To see only folder names at one level, add "delimiter": "/"'
            if action in LIST
            else 'only list actions such as s3:ListBucket take "prefix"',
        )
        entry = catalog()[1][action]
        formats = entry[1]
        if not formats:
            # An all-resource action: accept ["*"] or [] in both task scopes and grants.
            require(
                len(entry) == 5 and targets in ((), ("*",)) and not generated,
                UNSUPPORTED,
                f'{action} applies to all resources; use "resources": ["*"]',
            )
            return cls(region, action, ())
        require(
            (targets or generated) and "UNRESOLVED" not in formats,
            UNSUPPORTED,
            f"{action} needs resource ARNs",
        )
        if generated:
            require(
                action == "ec2:CreateVolume"
                and generated == (f"arn:{regions()[region]}:ec2:{region}:{account}:volume/*",),
                UNSUPPORTED,
            )
        if action == "ec2:CreateVolume" and grant:
            require(generated, UNSUPPORTED)
        for arn in targets:
            require(
                arn.isascii() and arn.isprintable() and "?" not in arn and "${" not in arn,
                UNSUPPORTED,
            )
            parts = arn.split(":", 5)
            require(
                len(parts) == 6
                and parts[0] == "arn"
                and parts[1] == regions()[region]
                and parts[3] in ("", region)
                and parts[4] in ("", account),
                UNSUPPORTED,
                f"{arn} must be an ARN in region {region} and account {account}",
            )
            if svc == "neptune-db":
                require(
                    arn.endswith("/*")
                    and re.fullmatch(r"[A-Za-z0-9-]+/\*", parts[5])
                    and any(matches(f, arn, region, account) for f in formats),
                    UNSUPPORTED,
                )
                continue
            if action == GROUP:
                require(arn.endswith(":*"), UNSUPPORTED)
                arn = arn[:-2]
            wildcard = arn.endswith("*")
            require(
                "*" not in arn.removesuffix("*") and not (grant and wildcard),
                UNSUPPORTED,
                "access requests need exact ARNs"
                if grant and wildcard
                else "use * only at the end of a resource ARN",
            )
            literal = arn[:-1] + "X" if wildcard else arn
            valid = [f for f in formats if matches(f, literal, region, account)]
            require(valid, UNSUPPORTED, f"{action} does not accept the resource {arn}")
            if wildcard:
                require(len(valid) == 1 and valid[0].endswith("}") and action != GROUP, UNSUPPORTED)
                body = arn.split(":", 5)[5]
                require(
                    re.split("[:/]", body)[-1] != "*"
                    or len(re.split("[:/]", body)) >= 3
                    or svc == "s3",
                    UNSUPPORTED,
                )
            if action == "ec2:CreateVolume":
                require(bool(generated) and ":snapshot/" in arn and not wildcard, UNSUPPORTED)
            if action in READ | LIST | {"s3:ListBucketMultipartUploads"}:
                require(arn.startswith(f"arn:{regions()[region]}:s3:::"), UNSUPPORTED)
                bucket, _, key = parts[5].partition("/")
                if action in LIST and folders:
                    require(
                        prefix == "" or (prefix.strip("/") != "" and prefix.endswith("/")),
                        detail='"prefix" must be a folder such as "events/"; '
                        "leave it out to list the bucket root",
                    )
                elif action in LIST:
                    require(
                        prefix.strip("/") != "" and prefix.endswith("/"),
                        detail='name a folder such as "events/". To see the folders at the '
                        'bucket root, send "delimiter": "/" without "prefix"',
                    )
                if action in READ or prefix:
                    try:
                        Target(
                            bucket=bucket,
                            path=key.removesuffix("*") if action in READ else prefix,
                            kind="prefix" if wildcard or prefix else "object",
                        )
                    except ValueError:
                        raise Error(
                            UNSUPPORTED, f"{arn} is not a valid S3 object or folder path"
                        ) from None
                else:
                    require(
                        not key and not wildcard,
                        UNSUPPORTED,
                        f'{action} takes the bucket ARN arn:aws:s3:::BUCKET and a "prefix"',
                    )
        return cls(region, action, targets, prefix, generated, folders, subfolders)

    @property
    def targets(self):
        return self.resources + self.generated or ("*",)

    def wire(self, owner=False):
        obj = {"actions": [self.action], "region": self.region, "resources": list(self.resources)}
        if owner and self.targets == ("*",):
            obj["resources"] = ["*"]
        if self.prefix:
            obj["prefix"] = self.prefix
        if self.folders:
            obj["delimiter"] = "/"
        if self.subfolders:
            obj["subfolders"] = True
        if self.generated:
            obj["generated_resources"] = list(self.generated)
        return obj

    def covers(self, other):
        if (self.region, self.action, self.generated) != (
            other.region,
            other.action,
            other.generated,
        ):
            return False
        if self.prefix and not other.prefix.startswith(self.prefix):
            return False
        # A one-level listing covers only one-level listings: the same level, or any level
        # below it with subfolders. It never covers a recursive listing.
        if self.folders and not (
            other.folders
            and (
                other.prefix.startswith(self.prefix)
                if self.subfolders
                else other.prefix == self.prefix and not other.subfolders
            )
        ):
            return False
        formats = catalog()[1][self.action][1]
        for target in other.resources:
            if target in self.resources:
                continue
            parents = [p for p in self.resources if encompasses(p, target)]
            if not parents:
                return False
            account = target.split(":")[4]
            for fmt in formats:
                if matches(
                    fmt, target[:-1] + "X" if target.endswith("*") else target, self.region, account
                ) and not any(matches(fmt, p[:-1] + "X", self.region, account) for p in parents):
                    return False
        return True

    def overlaps(self, other):
        if self.action != other.action:
            return False
        if self.prefix and not (
            self.prefix.startswith(other.prefix) or other.prefix.startswith(self.prefix)
        ):
            return False
        return any(
            (self.region == other.region or (a != "*" and not a.split(":")[3]))
            and (encompasses(a, b) or encompasses(b, a))
            for a in self.targets
            for b in other.targets
        )

    def risk(self):
        entry = catalog()[1][self.action]
        level = entry[3] if len(entry) > 3 else ""
        if (
            self.action in BLOCK
            or (
                self.action.startswith("sts:")
                and self.action
                not in {
                    "sts:GetCallerIdentity",
                    "sts:GetAccessKeyInfo",
                    "sts:DecodeAuthorizationMessage",
                }
            )
            or entry[0] == "IsTaggingOnly"
            or level == "Tagging"
            or entry[0] == "IsPermissionManagement"
            or level.lower() == "permissions management"
            or re.search(
                r":(Get|Create|Issue|Generate).*"
                r"(Credentials?|AuthToken|SessionToken|BearerToken|AccessKey)$",
                self.action,
            )
        ):
            return "deny"
        if (
            entry[0]
            or level not in ("Read", "List")
            or self.action in SENSITIVE
            or re.search("credential|token|password|secret|signin", self.action, re.I)
        ):
            return "ask"
        return "allow"

    def equivalents(self):
        if self.action in LIST | {"s3:ListBucketMultipartUploads"}:
            for act in READ:
                yield Statement(
                    self.region, act, tuple(f"{t}/{self.prefix}*" for t in self.targets)
                )
        if self.action == GROUP:
            yield Statement(
                self.region,
                "logs:GetLogEvents",
                tuple(t[:-1] + "log-stream:*" for t in self.targets),
            )
        for a, b in [
            ("s3:GetObjectVersion", "s3:GetObject"),
            ("dynamodb:BatchGetItem", "dynamodb:GetItem"),
        ]:
            if self.action == a:
                yield replace(self, action=b)


def parse_all(raws, account, *, grant=False):
    """Check every statement, so one reply names all the problems."""
    result, problems = [], []
    for i, raw in enumerate(raws):
        try:
            result.append(Statement.parse(raw, account, grant=grant))
        except Error as e:
            problems.append((i, e))
    if len(problems) == 1 and len(raws) == 1:
        raise problems[0][1]
    if problems:
        detail = "; ".join(f"statement {i}: {e.detail or e}" for i, e in problems)
        raise Error(str(problems[0][1]), detail)
    return tuple(result)


def document(statements, sts_region=None):
    items = []
    for st in statements:
        conditions = {"StringEquals": {"aws:RequestedRegion": st.region}}
        if st.folders:
            conditions["StringEquals"]["s3:delimiter"] = "/"
            if st.prefix:
                conditions["StringEquals"]["s3:prefix"] = st.prefix
            else:
                # The bucket root: no prefix, or an empty one.
                conditions["StringEqualsIfExists"] = {"s3:prefix": ""}
        elif st.prefix:
            conditions["StringLike"] = {"s3:prefix": st.prefix + "*"}
        items.append(
            {
                "Effect": "Allow",
                "Action": st.action,
                "Resource": list(st.targets),
                "Condition": conditions,
            }
        )
    require(items, UNSUPPORTED)
    if sts_region:
        items.append(
            {
                "Effect": "Allow",
                "Action": "sts:GetScopedCredentials",
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:RequestedRegion": sts_region}},
            }
        )
    doc = dumps({"Version": "2012-10-17", "Statement": items})
    require(len(doc) <= 2048, "policy_too_large")
    return doc


def version_targets(bounds):
    targets = {}
    for st in bounds:
        service = st.action.partition(":")[0]
        if service not in {"neptune-db", "es"}:
            continue
        for arn in st.targets:
            require(arn != "*" and ("*" not in arn or service == "neptune-db"), UNSUPPORTED)
            targets[arn] = (
                "Neptune engine (e.g. 1.2.0.0)"
                if service == "neptune-db"
                else "Engine and software (e.g. OpenSearch 3.7 R20260929)"
            )
    return targets


def compatible(arn, value):
    if arn.split(":")[2] == "neptune-db":
        return bool(re.fullmatch(r"\d+\.\d+\.\d+\.\d+", value)) and tuple(
            map(int, value.split("."))
        ) >= (1, 2, 0, 0)
    match = re.fullmatch(r"(OpenSearch|Elasticsearch) (\d+)\.(\d+)(?:\.\d+)? R(\d{8})", value)
    if not match:
        return False
    engine, major, minor, release = match.groups()
    version = (int(major), int(minor))
    minimum = 20260929
    if engine == "Elasticsearch":
        if version < (6, 2):
            minimum = 20260626
        elif version < (7, 9):
            minimum = 20260720
    return int(release) >= minimum
