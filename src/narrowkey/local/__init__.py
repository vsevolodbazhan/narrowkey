"""Local Development broker. BUILD changes whenever the installed code changes."""

import hashlib
from pathlib import Path

from narrowkey import __version__


def _build():
    digest = hashlib.sha256(__version__.encode())
    for path in sorted(Path(__file__).parents[1].rglob("*.py")):
        digest.update(path.read_bytes())
    return digest.hexdigest()[:12]


BUILD = _build()
