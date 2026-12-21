"""The private stdio connection is bound by the harness to a single task and agent."""

import base64
import secrets
from contextlib import closing
from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from narrowkey.aws import Session, client
from narrowkey.broker import Broker
from narrowkey.policy import Action, Request, Scope, Target


def server(broker: Broker) -> MCPServer:
    app = MCPServer("narrowkey", log_level="ERROR")
    grants: dict[str, tuple[Scope, Session]] = {}

    @app.tool()
    def request_access(request: Request) -> dict[str, str]:
        """Request a grant. Use the handle for read_object or list_prefix."""
        try:
            session = broker.issue(request)
        except Exception:
            raise ToolError("Access denied") from None
        handle = secrets.token_urlsafe()
        grants[handle] = (request.scope, session)
        return {"handle": handle, "expires": session.expires.isoformat()}

    def authorized(handle: str, action: Action, path: str) -> tuple[Any, Target]:
        scope, session = grants[handle]
        target = Target(
            bucket=scope.target.bucket, kind="prefix" if action == "list" else "object", path=path
        )
        if action not in scope.actions or not scope.target.covers(target):
            raise ToolError("Outside grant")
        if session.expires <= broker.clock():
            del grants[handle]
            raise ToolError("Expired")
        return client("s3", broker.region, session), target

    @app.tool()
    def read_object(handle: str, key: str, offset: int = 0) -> str:
        """Read up to 1 MiB at a byte offset from a literal key. Returns base64."""
        try:
            if offset < 0:
                raise ToolError("Invalid offset")
            s3, target = authorized(handle, "read", key)
            result = s3.get_object(
                Bucket=target.bucket, Key=target.path, Range=f"bytes={offset}-{offset + 1048575}"
            )
            with closing(result["Body"]) as body:
                if result.get("ServerSideEncryption") != "AES256":
                    raise ToolError("Unsupported encryption")
                return base64.b64encode(body.read(1048576)).decode("ascii")
        except Exception:
            raise ToolError("Read denied or unavailable") from None

    @app.tool()
    def list_prefix(handle: str, prefix: str, continuation: str | None = None) -> dict[str, Any]:
        """List one page of keys below a literal prefix ending in /."""
        try:
            s3, target = authorized(handle, "list", prefix)
            token = {"ContinuationToken": continuation} if continuation else {}
            page = s3.list_objects_v2(Bucket=target.bucket, Prefix=target.path, **token)
            return {
                "keys": [item["Key"] for item in page.get("Contents", [])],
                "next": page.get("NextContinuationToken"),
            }
        except Exception:
            raise ToolError("Listing denied or unavailable") from None

    return app
