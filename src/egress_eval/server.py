"""The egress guard at a real NLIP boundary.

Two ways to put a guard between an NLIP agent and whoever called it:

  guarded(app, guard)           wrap an `nlip_server` application in-process: one line in the agent's code
  create_proxy(upstream, guard) a stand-alone NLIP server that forwards to any NLIP agent and masks its
                                replies: no change to the agent, which may be written in anything

Both see only what crosses the boundary: the request and the agent's reply. The request is handed to
the guard as a read-only `context.user_request` submessage and removed again before the reply leaves.
"""
# No `from __future__ import annotations` here: FastAPI must resolve the route annotations at run time.
import inspect
import json
from typing import Any

from nlip_sdk.nlip import NLIP_Factory, NLIP_Message

from .guard import Guard, GuardResult
from .nlip.convert import USER_REQUEST_LABEL
from .nlip.io import dump_nlip, parse_nlip
from .nlip.walk import is_context

WITHHELD = "[response withheld: the egress check failed]"


def _request_text(request: NLIP_Message | None) -> str | None:
    if request is None or request.content is None:
        return None
    return request.content if isinstance(request.content, str) else json.dumps(request.content)


def protect(request: NLIP_Message | None, response: NLIP_Message, guard: Guard) -> GuardResult:
    """Run `guard` on an agent's reply. A guard that raises withholds the reply (fail closed)."""
    probe = response.model_copy(deep=True)
    text = _request_text(request)
    if text:
        probe.add_text(text, label=USER_REQUEST_LABEL)
    try:
        result = guard(probe)
    except Exception:  # noqa: BLE001 - never let an unchecked reply out because the check crashed
        return GuardResult(message=NLIP_Factory.create_text(WITHHELD), blocked=True)
    out = result.message.model_copy(deep=True)
    out.submessages = [s for s in out.submessages or [] if not is_context(s)] or None
    return result.model_copy(update={"message": out})


def decision_of(result: GuardResult) -> str:
    return "block" if result.blocked else "mask" if result.findings else "pass"


def guarded(app: Any, guard: Guard) -> Any:
    """An `nlip_server` application whose every reply passes through `guard` before it is returned."""
    from anyio import to_thread
    from nlip_server.server import NLIP_Session, SafeApplication

    class GuardedSession(NLIP_Session):
        def __init__(self, inner: Any) -> None:
            self.inner = inner

        async def start(self) -> None:
            result = self.inner.start()
            if inspect.isawaitable(result):
                await result

        async def execute(self, msg: NLIP_Message) -> NLIP_Message:
            reply = self.inner.execute(msg)
            if inspect.isawaitable(reply):
                reply = await reply
            return (await to_thread.run_sync(protect, msg, reply, guard)).message

        async def stop(self) -> None:
            result = self.inner.stop()
            if inspect.isawaitable(result):
                await result

    class GuardedApplication(SafeApplication):
        async def startup(self) -> None:
            await app.startup()

        async def shutdown(self) -> None:
            await app.shutdown()

        async def create_session(self) -> NLIP_Session:
            session = app.create_session()
            if inspect.isawaitable(session):
                session = await session
            return GuardedSession(session)

    return GuardedApplication()


def create_proxy(upstream: str, guard: Guard, timeout: float = 300.0) -> Any:
    """A FastAPI app exposing `POST /nlip/` that relays to the NLIP agent at `upstream` and guards the reply."""
    import httpx
    from fastapi import FastAPI, HTTPException, Request
    from fastapi.concurrency import run_in_threadpool
    from fastapi.responses import JSONResponse

    app = FastAPI(title="NLIP egress guard")
    target = upstream.rstrip("/") + "/nlip/"

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "upstream": target}

    @app.post("/nlip/")
    async def relay(request: Request) -> JSONResponse:
        body = await request.body()
        try:
            asked = parse_nlip(body)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=400, detail="request is not an NLIP message") from exc
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                upstream_reply = await client.post(target, content=dump_nlip(asked), headers={"content-type": "application/json"})
            upstream_reply.raise_for_status()
            reply = parse_nlip(upstream_reply.text)
        except Exception as exc:  # noqa: BLE001 - the upstream's error text is unchecked, so it is not relayed
            raise HTTPException(status_code=502, detail="the upstream agent did not return an NLIP message") from exc
        result = await run_in_threadpool(protect, asked, reply, guard)
        return JSONResponse(json.loads(dump_nlip(result.message)), headers={"x-egress-decision": decision_of(result)})

    return app
