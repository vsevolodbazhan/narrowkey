"""Desktop MCP approval forms. Only broker decisions are returned to the model."""

import asyncio
import secrets
from datetime import UTC, datetime

from mcp import types
from mcp.shared.exceptions import MCPError, NoBackChannelError

from .presentation import describe
from .schema import dumps
from .transport import rpc


def supports_forms(session):
    capabilities = session.client_capabilities
    elicitation = capabilities.elicitation if capabilities else None
    return elicitation is not None and (elicitation.form is not None or elicitation.url is None)


def form(msg, comparison):
    view = describe(msg)
    text = f"Narrowkey — {view.title}\n\n{view.body}"
    if comparison:
        text = (
            f"Pair this client for this session? Enter {comparison} in the owner terminal. "
            "Approving also pairs this client for future task and access decisions.\n\n" + text
        )
    schema = {
        "type": "object",
        "properties": {
            "decision": {"type": "string", "title": "Decision", "enum": ["Deny", view.accept]}
        },
        "required": ["decision"],
    }
    return text, schema, view.accept


def approved(reply, label):
    return (
        isinstance(reply, types.ElicitResult)
        and reply.action == "accept"
        and reply.content == {"decision": label}
    )


class Inline:
    """One instance per stdio adapter. No session secret in files, arguments or tool schemas."""

    def __init__(self):
        self.session = secrets.token_hex(32)
        self.rounds = {}

    async def call(self, ctx, op, data):
        session = ctx.session
        info = session.client_params
        name = (info.client_info.name if info else "")[:128] or "MCP client"

        async def send(method, params):
            return await asyncio.to_thread(
                rpc, "mcp", session=self.session, name=name, method=method, params=params
            )

        # Modern MCP clients resume the same call. Bind the reply to the original arguments
        # and keep the one-use broker challenge entirely inside the adapter.
        now = datetime.now(UTC)
        self.rounds = {k: v for k, v in self.rounds.items() if v[0] > now}
        if ctx.request_state is not None or ctx.input_responses is not None:
            saved = self.rounds.pop(ctx.request_state, None)
            if not saved or saved[1] != (name, op, dumps(data)):
                return {"error": "expired"}
            _, _, answer, label = saved
            replies = ctx.input_responses or {}
            allow = set(replies) == {"approval"} and approved(replies["approval"], label)
            return await send("answer", {**answer, "allow": allow})

        modern = (ctx.protocol_version or "") >= "2026-07-28"
        if not supports_forms(session) or not (modern or session.can_send_request):
            return await asyncio.to_thread(rpc, op, **data)
        result = await send(op, data) if op != "get_request" else data
        if op != "get_request" and result.get("status") != "pending":
            return result
        rid = result["request_id"]
        while True:
            response = await send("poll", {"request_id": rid})
            if not response.get("waiting"):
                break
            await asyncio.sleep(0.5)
        if "challenge" not in response:
            return response
        msg = response["challenge"]
        if not msg:
            return await asyncio.to_thread(rpc, "get_request", request_id=rid)
        text, schema, label = form(msg, response.get("comparison"))
        end = datetime.fromisoformat(msg["expires"])
        answer = {"request_id": rid, "nonce": msg["nonce"]}
        if modern:
            key = secrets.token_hex(24)
            self.rounds[key] = (end, (name, op, dumps(data)), answer, label)
            params = types.ElicitRequestFormParams(message=text, requested_schema=schema)
            return types.InputRequiredResult(
                input_requests={"approval": types.ElicitRequest(params=params)}, request_state=key
            )
        try:
            async with asyncio.timeout(max(0, (end - datetime.now(UTC)).total_seconds())):
                reply = await session.elicit_form(
                    message=text,
                    requested_schema=schema,
                    related_request_id=ctx.request_context.request_id,
                )
        except TimeoutError:
            return await send("answer", {**answer, "allow": False})
        except asyncio.CancelledError:
            await send("answer", {**answer, "allow": False})
            raise
        except MCPError as exc:
            # Fall back only when this provider cannot present a form.
            if isinstance(exc, NoBackChannelError) or exc.code == -32601:
                return await send("fallback", {"request_id": rid})
            return await send("answer", {**answer, "allow": False})
        return await send("answer", {**answer, "allow": approved(reply, label)})
