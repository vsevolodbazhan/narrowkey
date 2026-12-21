"""Run a trusted, credential-free image with just a private MCP pipe pair.

By default the container has no network. With allowed hosts, it joins an internal Docker
network whose only exit is a proxy container that tunnels HTTPS to those hosts alone.
"""

import os
import re
import secrets
import shutil
import subprocess  # nosec B404
import sys
import time
from collections.abc import Sequence
from contextlib import ExitStack, contextmanager
from pathlib import Path

from narrowkey import proxy
from narrowkey.policy import Denied, Task

HOST = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
# Never let a passed variable carry AWS or proxy settings into the sandbox.
RESERVED = re.compile(r"^(AWS_|HTTPS?_PROXY$|NO_PROXY$|ALL_PROXY$|HOME$|PATH$)", re.IGNORECASE)
HARDENING = [
    "--rm",
    "--pull=never",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--user=65534:65534",
]


def s3_hosts(task: Task, region: str) -> tuple[str, ...]:
    """Return the regional S3 endpoints needed for the task's buckets."""
    buckets = sorted({scope.target.bucket for scope in task.scopes})
    return (
        f"s3.{region}.amazonaws.com",
        *(f"{bucket}.s3.{region}.amazonaws.com" for bucket in buckets),
    )


def validate(image: str, hosts: Sequence[str], names: Sequence[str]) -> None:
    if not image or image.startswith("-") or any(not HOST.match(h) for h in hosts):
        raise Denied
    if any(not NAME.match(n) or RESERVED.match(n) or n not in os.environ for n in names):
        raise Denied


def agent_args(
    docker: str,
    image: str,
    command: Sequence[str],
    network: str,
    names: Sequence[str] = (),
    proxy_url: str | None = None,
) -> list[str]:
    env = ["HOME=/tmp", "PATH=/usr/local/bin:/usr/bin:/bin", "AWS_EC2_METADATA_DISABLED=true"]
    if proxy_url:
        env += [f"{k}={proxy_url}" for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY")]
        env += ["NO_PROXY=", "no_proxy="]
    return [
        docker,
        "run",
        "-i",
        *HARDENING,
        f"--network={network}",
        "--pids-limit=128",
        "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=64m",
        "--entrypoint=/usr/bin/env",
        # Values given by name come from this process's environment, never from argv.
        *(f"--env={item}" for item in [*env, *names]),
        image,
        *command,
    ]


def proxy_args(docker: str, image: str, name: str, hosts: Sequence[str]) -> list[str]:
    return [
        docker,
        "run",
        "-d",
        *HARDENING,
        f"--name={name}",
        "--network=bridge",
        "--pids-limit=64",
        "--memory=128m",
        "--entrypoint=/usr/bin/env",
        image,
        "python3",
        "-I",
        "-c",
        Path(proxy.__file__).read_text(),
        ",".join(sorted(set(hosts))),
    ]


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    # Every argument comes from the trusted launcher or a validated value.
    return subprocess.run(  # noqa: S603  # nosec B603
        list(args), check=check, capture_output=True, text=True, timeout=60
    )


@contextmanager
def egress(binary: str, image: str, hosts: Sequence[str]):
    """Yield an internal network and proxy URL. Remove both afterwards."""
    tag = secrets.token_hex(6)
    network, name = f"narrowkey-{tag}", f"narrowkey-proxy-{tag}"
    with ExitStack() as cleanup:
        docker(binary, "network", "create", "--internal", network)
        cleanup.callback(docker, binary, "network", "rm", network, check=False)
        cleanup.callback(docker, binary, "rm", "-f", name, check=False)
        docker(*proxy_args(binary, image, name, hosts))
        docker(binary, "network", "connect", network, name)
        deadline = time.monotonic() + 15
        while "ready" not in docker(binary, "logs", name, check=False).stdout:
            if time.monotonic() > deadline:
                raise Denied
            time.sleep(0.2)
        yield network, f"http://{name}:{proxy.PORT}"


def run_agent(
    image: str,
    command: list[str],
    serve: list[str],
    hosts: Sequence[str] = (),
    names: Sequence[str] = (),
    proxy_image: str | None = None,
) -> int:
    binary = shutil.which("docker")
    if not binary:
        raise Denied
    validate(image, hosts, names)
    if proxy_image is not None:
        validate(proxy_image, (), ())
    with ExitStack() as stack:
        network, proxy_url = "none", None
        if hosts:
            network, proxy_url = stack.enter_context(egress(binary, proxy_image or image, hosts))
        return pipe(agent_args(binary, image, command, network, names, proxy_url), serve)


def pipe(args: list[str], serve: list[str]) -> int:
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
