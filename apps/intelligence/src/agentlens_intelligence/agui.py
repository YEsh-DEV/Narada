"""AG-UI protocol event tracker for public-only live investigation progress."""

from __future__ import annotations

import inspect
import time
from typing import Any, Callable

from ag_ui.core import (
    Event,
    RunErrorEvent,
    RunFinishedEvent,
    RunStartedEvent,
    StateSnapshotEvent,
    StepFinishedEvent,
    StepStartedEvent,
    ToolCallEndEvent,
    ToolCallResultEvent,
    ToolCallStartEvent,
)
from pydantic import TypeAdapter

EVENT_ADAPTER: TypeAdapter[Event] = TypeAdapter(Event)


class AgUiProgressTracker:
    """Records & optionally streams SDK-valid AG-UI events without private reasoning or secrets."""

    def __init__(
        self,
        thread_id: str,
        run_id: str,
        on_event: Callable[[str, dict[str, Any]], Any] | None = None,
    ) -> None:
        self._thread_id = thread_id
        self._run_id = run_id
        self._on_event = on_event
        self._events: list[dict[str, Any]] = []
        self.aborted = False

    def _ts(self) -> int:
        return int(time.time() * 1000)

    async def _record(self, event_type: str, event_obj: Event) -> None:
        payload = event_obj.model_dump(mode="json", by_alias=True, exclude_none=True)
        EVENT_ADAPTER.validate_python(payload)
        self._events.append({"event_type": event_type, "payload": payload})
        if self._on_event is not None:
            res = self._on_event(event_type, payload)
            if inspect.isawaitable(res):
                ok = await res
                if ok is False:
                    self.aborted = True

    async def start_run(self) -> None:
        await self._record(
            "RUN_STARTED",
            RunStartedEvent(thread_id=self._thread_id, run_id=self._run_id, timestamp=self._ts()),
        )

    async def start_step(self, step_name: str) -> None:
        await self._record(
            "STEP_STARTED",
            StepStartedEvent(step_name=step_name, timestamp=self._ts()),
        )

    async def finish_step(self, step_name: str, summary: dict[str, Any] | None = None) -> None:
        await self._record(
            "STEP_FINISHED",
            StepFinishedEvent(
                step_name=step_name,
                metadata={"summary": summary} if summary else None,
                timestamp=self._ts(),
            ),
        )

    async def start_tool_call(self, tool_call_id: str, tool_name: str) -> None:
        await self._record(
            "TOOL_CALL_START",
            ToolCallStartEvent(
                tool_call_id=tool_call_id,
                tool_call_name=tool_name,
                timestamp=self._ts(),
            ),
        )

    async def finish_tool_call(self, tool_call_id: str, message_id: str, summary: str) -> None:
        await self._record(
            "TOOL_CALL_END",
            ToolCallEndEvent(tool_call_id=tool_call_id, timestamp=self._ts()),
        )
        await self._record(
            "TOOL_CALL_RESULT",
            ToolCallResultEvent(
                message_id=message_id,
                tool_call_id=tool_call_id,
                content=summary[:256],
                timestamp=self._ts(),
            ),
        )

    async def emit_snapshot(self, snapshot: dict[str, Any]) -> None:
        await self._record(
            "STATE_SNAPSHOT",
            StateSnapshotEvent(snapshot=snapshot, timestamp=self._ts()),
        )

    async def finish_run(self, result: dict[str, Any]) -> None:
        await self._record(
            "RUN_FINISHED",
            RunFinishedEvent(thread_id=self._thread_id, run_id=self._run_id, result=result, timestamp=self._ts()),
        )

    async def error_run(self, message: str, code: str = "EXECUTION_ERROR") -> None:
        await self._record(
            "RUN_ERROR",
            RunErrorEvent(message=message[:256], code=code, timestamp=self._ts()),
        )

    @property
    def events(self) -> list[dict[str, Any]]:
        return list(self._events)
