"""Desktop MCP approval forms. Only broker decisions are returned to the model."""

import asyncio
import secrets
from datetime import UTC, datetime

from mcp import types
from mcp.shared.exceptions import MCPError, NoBackChannelError

from .presentation import MARKS, describe
from .schema import dumps
from .transport import rpc


def supports_forms(session):
    capabilities = session.client_capabilities
    elicitation = capabilities.elicitation if capabilities else None
    return elicitation is not None and (elicitation.form is not None or elicitation.url is None)


def form(msg):
    """Some clients show only two lines before folding the rest: put what matters there."""
    view = describe(msg, inline=True)
    head, _, rest = view.body.partition("\n\n")
    lines = rest.splitlines()
    second = ""
    labels = ("Access", *MARKS.values())
    first = next((i for i, line in enumerate(lines) if line.split(" ", 1)[0] in labels), None)
    if first is not None:
        label, _, value = lines[first].partition(" ")
        marked = label != "Access"
        more = 0
        while first + 1 + more < len(lines) and (
            lines[first + 1 + more].startswith(" ")
            or (marked and lines[first + 1 + more].split(" ", 1)[0] in MARKS.values())
        ):
            more += 1
        # A marked permission keeps its mark, so the folded form says what happens to it.
        second = f"{label}: {value.strip()}" if marked else value.strip()
        if more:
            second += f" and {more} more"
        else:
            lines.pop(first)
    if first is None:
        # Several permissions: show the first one that needs approval, then the count.
        for label in ("Needs approval", "Already allowed"):
            if label in lines:
                start = lines.index(label) + 1
                group = []
                while start + len(group) < len(lines) and lines[start + len(group)].startswith(" "):
                    group.append(lines[start + len(group)].strip())
                if group:
                    second = f"{label}: {group[0]}"
                    if len(group) > 1:
                        second += f" and {len(group) - 1} more"
                    break
    title = f"Narrowkey {view.title[0].lower()}{view.title[1:]}: {head}"
    text = "\n".join([title, *([second] if second else []), "", *lines]).rstrip()
    # No fields: the client's Accept approves and Decline denies, in one step.
    schema = {"type": "object", "properties": {}}
    return text, schema, view.accept


def approved(reply, label):
    """Only an explicit Accept on this form approves. Decline, cancel and timeouts deny."""
    return isinstance(reply, types.ElicitResult) and reply.action == "accept"


class Inline:
    """One instance per stdio adapter. No session secret in files, arguments or tool schemas."""

    def __init__(self, client=None):
        self.session = secrets.token_hex(32)
        self.client = client
        self.rounds = {}

    async def call(self, ctx, op, data):
        session = ctx.session
        info = session.client_params
        # Setup records the --client name of each connected agent. Reported names stay untrusted.
        name = self.client or (info.client_info.name if info else "")[:128] or "MCP client"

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
        text, schema, label = form(msg)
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
