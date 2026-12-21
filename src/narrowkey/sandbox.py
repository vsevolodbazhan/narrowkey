"""Run a trusted, credential-free image with just a private MCP pipe pair."""

import shutil
import subprocess  # nosec B404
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
    # The command follows the validated image name and runs only inside Docker.
    with subprocess.Popen(  # noqa: S603  # nosec B603
        args,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as agent:
        try:
            # The trusted CLI constructs the broker argv before the agent starts.
            with subprocess.Popen(  # noqa: S603  # nosec B603
                serve, stdin=agent.stdout, stdout=agent.stdin
            ) as broker:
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
