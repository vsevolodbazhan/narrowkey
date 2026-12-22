"""Bounded, strict wire and policy inputs. Never coerce a string to a boolean or number."""

import json
import re
from datetime import datetime

import yaml


class Error(Exception):
    """A stable code crosses the broker boundary. The detail tells an agent how to fix it."""

    def __init__(self, code, detail=None):
        super().__init__(code)
        self.detail = detail


def require(ok, code="invalid_request", detail=None):
    if not ok:
        raise Error(code, detail)


def reply(exc):
    """Wire form of an error."""
    if not isinstance(exc, Error):
        return {"error": "invalid_request"}
    return {"error": str(exc), **({"detail": exc.detail} if exc.detail else {})}


def unique(pairs):
    out = {}
    for k, v in pairs:
        require(isinstance(k, str) and k not in out)
        out[k] = v
    return out


class Loader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        return unique(self.construct_pairs(node, deep=True))


def dumps(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def checked(value, depth=0):
    require(depth < 16)
    if isinstance(value, dict):
        for k, v in value.items():
            checked(k, depth + 1)
            checked(v, depth + 1)
    elif isinstance(value, list):
        for part in value:
            checked(part, depth + 1)
        require(len(set(map(dumps, value))) == len(value))
    elif isinstance(value, str):
        require(
            value.strip() and len(value.encode()) <= 4096,
            detail="empty text is not allowed; to list the bucket root, "
            'send "delimiter": "/" without "prefix"'
            if not value.strip()
            else "text longer than 4096 bytes",
        )
    else:
        require(type(value) in (bool, int))
    return value


def parse(raw, policy=False):
    require(len(raw) <= 65536)
    try:
        if policy:
            require(not any(isinstance(t, yaml.tokens.AliasToken) for t in yaml.scan(raw)))
            data = yaml.load(raw, Loader=Loader)  # noqa: S506  # nosec B506
        else:
            data = json.loads(raw, object_pairs_hook=unique)
        require(isinstance(data, dict))
        return checked(data)
    except (ValueError, TypeError, yaml.YAMLError, RecursionError) as exc:
        raise Error("invalid_request") from exc


def fields(data, mandatory="", optional=""):
    require(isinstance(data, dict), detail="expected a JSON object")
    keys = set(mandatory.split())
    allowed = keys.union(optional.split())
    missing = sorted(keys - data.keys())
    unknown = sorted(set(data) - allowed)
    detail = "; ".join(
        [
            *(["missing " + ", ".join(missing)] if missing else []),
            *(["unknown " + ", ".join(unknown)] if unknown else []),
            "allowed: " + ", ".join(sorted(allowed)),
        ]
    )
    require(not missing and not unknown, detail=detail)


def strings(value, empty=False):
    require(isinstance(value, list) and (empty or value) and all(isinstance(x, str) for x in value))
    return value


def number(value, maximum=2**31 - 1):
    require(type(value) is int and 0 < value <= maximum)
    return value


def seconds(value, maximum=3600):
    require(isinstance(value, str) and re.fullmatch("[1-9][0-9]{0,5}[smh]", value))
    return number(int(value[:-1]) * {"s": 1, "m": 60, "h": 3600}[value[-1]], maximum)


def timestamp(value):
    require(isinstance(value, str) and value.endswith(("Z", "+00:00")))
    return datetime.fromisoformat(value).timestamp()
