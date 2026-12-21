"""Verify that documentation examples and internal links match the codebase."""

import json
import re
from pathlib import Path

from narrowkey.policy import Policy, Request, Task

ROOT = Path(__file__).resolve().parent.parent
DOC_FILES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]


def slugify(heading: str) -> str:
    slug = heading.strip().lower()
    slug = re.sub(r"[^\w\s-]", "", slug)
    return re.sub(r"\s+", "-", slug)


def test_usage_json_examples_validate():
    text = (ROOT / "docs" / "usage.md").read_text(encoding="utf-8")
    blocks = re.findall(r"```json\n(.*?)\n```", text, flags=re.DOTALL)
    assert len(blocks) == 3
    Policy.model_validate_json(blocks[0])
    Task.model_validate_json(blocks[1])
    Request.model_validate(json.loads(blocks[2])["request"])


def test_markdown_relative_links_and_anchors_exist():
    anchors: dict[Path, set[str]] = {}
    for path in DOC_FILES:
        text = re.sub(r"```.*?```", "", path.read_text(encoding="utf-8"), flags=re.DOTALL)
        headings = re.findall(r"^#+\s+(.*)$", text, flags=re.MULTILINE)
        anchors[path.resolve()] = {slugify(heading) for heading in headings}

    for path in DOC_FILES:
        text = re.sub(r"```.*?```", "", path.read_text(encoding="utf-8"), flags=re.DOTALL)
        for _, target in re.findall(r"\[([^\]]+)\]\(([^)]+)\)", text):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            file_part, _, fragment = target.partition("#")
            destination = (path.parent / file_part).resolve() if file_part else path.resolve()
            assert destination.exists(), f"{path.name}: broken link {target}"
            if fragment:
                assert fragment in anchors.get(destination, set()), (
                    f"{path.name}: broken anchor {target}"
                )
