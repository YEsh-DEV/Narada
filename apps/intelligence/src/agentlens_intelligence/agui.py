"""AG-UI protocol event tracker for public-only investigation progress."""

import time
from typing import Any

from ag_ui.core import (
    RunErrorEvent,
    RunFinishedEvent,
    RunStartedEvent,
    StateSnapshotEvent,
    StepFinishedEvent,
    StepStartedEvent,
)


class AgUiProgressTracker:
    """Records ordered AG-UI lifecycle and step events without exposing private reasoning."""

    def __init__(self, thread_id: str, run_id: str) -> None:
        self._thread_id = thread_id
        self._run_id = run_id
        self._events: list[dict[str, Any]] = []

    def _ts(self) -> int:
        return int(time.time() * 1000)

    def start_run(self) -> None:
        ev = RunStartedEvent(thread_id=self._thread_id, run_id=self._run_id, timestamp=self._ts())
        self._events.append({"event_type": "RUN_STARTED", "payload": ev.model_dump(mode="json", exclude_none=True)})

    def start_step(self, step_name: str) -> None:
        ev = StepStartedEvent(step_name=step_name, timestamp=self._ts())
        self._events.append({"event_type": "STEP_STARTED", "payload": ev.model_dump(mode="json", exclude_none=True)})

    def finish_step(self, step_name: str, summary: dict[str, Any] | None = None) -> None:
        ev = StepFinishedEvent(step_name=step_name, timestamp=self._ts())
        payload = ev.model_dump(mode="json", exclude_none=True)
        if summary:
            payload["summary"] = summary
        self._events.append({"event_type": "STEP_FINISHED", "payload": payload})

    def finish_run(self, result: dict[str, Any]) -> None:
        ev = RunFinishedEvent(thread_id=self._thread_id, run_id=self._run_id, result=result, timestamp=self._ts())
        self._events.append({"event_type": "RUN_FINISHED", "payload": ev.model_dump(mode="json", exclude_none=True)})

    def emit_snapshot(self, snapshot: dict[str, Any]) -> None:
        ev = StateSnapshotEvent(snapshot=snapshot, timestamp=self._ts())
        self._events.append({"event_type": "STATE_SNAPSHOT", "payload": ev.model_dump(mode="json", exclude_none=True)})

    def error_run(self, message: str, code: str = "EXECUTION_ERROR") -> None:
        ev = RunErrorEvent(message=message[:256], code=code, timestamp=self._ts())
        self._events.append({"event_type": "RUN_ERROR", "payload": ev.model_dump(mode="json", exclude_none=True)})

    @property
    def events(self) -> list[dict[str, Any]]:
        return list(self._events)
