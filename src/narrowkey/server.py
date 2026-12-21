"""The private stdio connection is bound by the harness to a single task and agent."""

import base64
import secrets
from contextlib import closing
from typing import Any

from botocore.exceptions import ClientError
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

    def authorized(handle: str, action: Action, path: str) -> tuple[Any, Scope]:
        grant = grants.get(handle)
        if grant is None:
            broker.refuse("grant", detail=f"unknown handle for {action}")
            raise ToolError("Unknown handle")
        scope, session = grant
        try:
            target = Target(
                bucket=scope.target.bucket,
                kind="prefix" if action == "list" else "object",
                path=path,
            )
        except ValueError:
            broker.refuse("grant", detail=f"invalid {action} path")
            raise ToolError("Invalid path") from None
        attempted = Scope(target=target, actions=(action,))
        if action not in scope.actions or not scope.target.covers(target):
            broker.refuse("grant", attempted, "outside grant")
            raise ToolError("Outside grant")
        if session.expires <= broker.clock():
            del grants[handle]
            broker.refuse("grant", attempted, "expired")
            raise ToolError("Expired")
        return client("s3", broker.region, session), attempted

    def refused_by_s3(attempted: Scope, error: ClientError) -> None:
        broker.refuse("s3", attempted, str(error.response.get("Error", {}).get("Code")))

    @app.tool()
    def read_object(handle: str, key: str, offset: int = 0) -> str:
        """Read up to 1 MiB at a byte offset from a literal key. Returns base64."""
        if offset < 0:
            raise ToolError("Invalid offset")
        s3, attempted = authorized(handle, "read", key)
        target = attempted.target
        try:
            result = s3.get_object(
                Bucket=target.bucket, Key=target.path, Range=f"bytes={offset}-{offset + 1048575}"
            )
            with closing(result["Body"]) as body:
                if result.get("ServerSideEncryption") != "AES256":
                    broker.refuse("s3", attempted, "unsupported encryption")
                    raise ToolError("Unsupported encryption")
                return base64.b64encode(body.read(1048576)).decode("ascii")
        except ToolError:
            raise
        except ClientError as error:
            refused_by_s3(attempted, error)
            raise ToolError("Read denied or unavailable") from None
        except Exception:
            raise ToolError("Read denied or unavailable") from None

    @app.tool()
    def list_prefix(handle: str, prefix: str, continuation: str | None = None) -> dict[str, Any]:
        """List one page of keys below a literal prefix ending in /."""
        s3, attempted = authorized(handle, "list", prefix)
        target = attempted.target
        try:
            token = {"ContinuationToken": continuation} if continuation else {}
            page = s3.list_objects_v2(Bucket=target.bucket, Prefix=target.path, **token)
            return {
                "keys": [item["Key"] for item in page.get("Contents", [])],
                "next": page.get("NextContinuationToken"),
            }
        except ClientError as error:
            refused_by_s3(attempted, error)
            raise ToolError("Listing denied or unavailable") from None
        except Exception:
            raise ToolError("Listing denied or unavailable") from None

    return app
