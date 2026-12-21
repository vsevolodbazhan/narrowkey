"""The private stdio connection is bound by the harness to a single task and agent."""

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from narrowkey.broker import Broker
from narrowkey.policy import Request


def server(broker: Broker) -> MCPServer:
    app = MCPServer("narrowkey", log_level="ERROR")

    @app.tool()
    def request_access(request: Request) -> dict[str, str]:
        """Request short-lived, stage-3 AWS STS credentials for one S3 target."""
        try:
            session = broker.issue(request)
        except Exception:
            raise ToolError("Access denied") from None
        if session.layers != 3:
            raise ToolError("Access denied")
        return {
            "access_key_id": session.key,
            "secret_access_key": session.secret,
            "session_token": session.token,
            "region": broker.region,
            "expires": session.expires.isoformat(),
        }

    return app
