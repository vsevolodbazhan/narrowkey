"""Run a trusted, credential-free image with just a private MCP pipe pair."""

import shutil
import subprocess
import sys

from narrowkey.policy import Denied


def run_agent(image: str, command: list[str], serve: list[str]) -> int:
    docker = shutil.which("docker")
    if not docker or not image or image.startswith("-"):
        raise Denied
    args = [
        docker,
        "run",
        "--rm",
        "--pull=never",
        "-i",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user=65534:65534",
        "--pids-limit=128",
        "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=64m",
        "--entrypoint=/usr/bin/env",
        image,
        "-i",
        "HOME=/tmp",
        "PATH=/usr/local/bin:/usr/bin:/bin",
        "AWS_EC2_METADATA_DISABLED=true",
        *command,
    ]
    # No shell, shared paths, terminal, Docker socket or inherited environment inside.
    with subprocess.Popen(  # noqa: S603
        args,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as agent:
        try:
            with subprocess.Popen(serve, stdin=agent.stdout, stdout=agent.stdin) as broker:  # noqa: S603
                if not (agent.stdin and agent.stdout and agent.stderr):
                    raise Denied
                agent.stdin.close()
                agent.stdout.close()
                for line in agent.stderr:
                    # The agent must not be able to render a fake approval prompt.
                    print("agent>", ascii(line.decode(errors="replace").rstrip()), file=sys.stderr)
                return agent.wait() or broker.wait()
        finally:
            if agent.poll() is None:
                agent.kill()
