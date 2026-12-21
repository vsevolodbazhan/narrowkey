"""Build a data-only IAM catalog from the AWS service authorization reference."""

import gzip
import hashlib
import json
import re
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import urlopen

STATE = Path.home() / (
    "Library/Application Support/Narrowkey"
    if sys.platform == "darwin"
    else ".local/state/narrowkey"
)


ACTIVE = STATE / "catalog.json.gz"

REFERENCE = "https://servicereference.us-east-1.amazonaws.com/"
DOCS = "https://docs.aws.amazon.com/service-authorization/latest/reference/"
BASELINE = Path(__file__).with_name("iam.json.gz")


def fetch(url: str) -> bytes:
    if not url.startswith((DOCS, REFERENCE)):
        raise ValueError("unexpected source")
    for attempt in range(3):
        try:
            with urlopen(url, timeout=30) as response:  # noqa: S310  # nosec B310
                return response.read(32 * 1024 * 1024)
        except OSError:
            if attempt == 2:
                raise
            time.sleep(attempt + 1)
    raise ValueError


def levels(page):
    raw = fetch(DOCS + page).decode()
    prefix = re.search(r"service prefix: `([\w-]+)`", raw)
    if not prefix:
        return {}
    out = {}
    for section in re.split(r"(?m)^## ", raw):
        if not section.startswith(("Actions defined", "Permission-only actions")):
            continue
        for row in section.splitlines():
            if not row.startswith("|"):
                continue
            cols = row.strip().strip("|").split("|")
            name = re.match(r"\s*\[?([\w-]+)", cols[0])
            if len(cols) == 5 and name and cols[-1].strip() not in ("", "---", "Access level"):
                out[prefix[1] + ":" + name[1]] = [cols[-1].strip(), []]
        for row in re.split(r"(?m)^- \*\*", section)[1:]:
            name = re.match(r"\s*\[?([\w-]+)", row)
            access = re.search(r"Access level:\*\* ([\w ,]+)", row)
            if name and access:
                out[prefix[1] + ":" + name[1]] = [
                    access[1].strip(),
                    sorted(set(re.findall(r"Dependent actions:\*\* ([\w-]+:\w+)", row))),
                ]
    return out


def service(entry):
    name = entry["service"]
    if not re.fullmatch(r"[\w-]+", name):
        raise ValueError(name)
    data = json.loads(fetch(f"{REFERENCE}v1/{name}/{name}.json"))
    resources = {
        r["Name"]: r.get("ARNFormats") or ["UNRESOLVED"] for r in data.get("Resources", [])
    }
    actions = {}
    for a in data.get("Actions", []):
        props = a.get("Annotations", {}).get("Properties", {})
        flag = next(
            (k for k in ("IsPermissionManagement", "IsTaggingOnly", "IsWrite") if props.get(k)), ""
        )
        actions[name + ":" + a["Name"]] = [
            flag,
            [f for r in a.get("Resources", []) for f in resources.get(r["Name"], ["UNRESOLVED"])],
            a.get("ActionConditionKeys", []),
        ]
    return actions


def build():
    index = json.loads(fetch(REFERENCE))
    pages = sorted(
        set(
            re.findall(
                r"\((list_[\w-]+\.md)\)",
                fetch(DOCS + "reference_policies_actions-resources-contextkeys.md").decode(),
            )
        )
    )
    result = {}
    with ThreadPoolExecutor(8) as pool:
        for part in pool.map(service, index):
            result.update(part)
        for part in pool.map(levels, pages):
            for action, (level, dependencies) in part.items():
                if action in result:
                    entry = result[action]
                    previous = entry[3] if len(entry) > 3 else level
                    if "Permissions management" in previous + level:
                        level = "Permissions management"
                    elif previous != level or "," in level:
                        level = "Mixed"
                    entry[3:] = [level, dependencies]
    if len(result) < 15000 or len(pages) < 300 or len(result["dynamodb:GetItem"]) != 5:
        raise ValueError("incomplete catalog")
    return gzip.compress(
        json.dumps(result, sort_keys=True, separators=(",", ":")).encode(), mtime=0
    )


def inspect_snapshot(data):
    entries = json.loads(gzip.decompress(data))
    if not isinstance(entries, dict) or len(entries) < 15000:
        raise ValueError("incomplete snapshot")
    for name, row in entries.items():
        if (
            not isinstance(name, str)
            or ":" not in name
            or len(row) not in (3, 5)
            or not isinstance(row[1], list)
            or not isinstance(row[2], list)
        ):
            raise ValueError("invalid snapshot")
    return hashlib.sha256(data).hexdigest(), entries


def install(data):
    inspect_snapshot(data)
    with tempfile.NamedTemporaryFile(dir=ACTIVE.parent, delete=False) as f:
        f.write(data)
    pending = Path(f.name)
    try:
        pending.replace(ACTIVE)
    finally:
        pending.unlink(missing_ok=True)


if __name__ == "__main__":
    candidate = build()
    pending = BASELINE.with_suffix(".pending")
    pending.write_bytes(candidate)
    pending.replace(BASELINE)
