"""Run slow work (key derivation, file I/O) off the UI thread so the window never freezes."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, QThreadPool, Signal

from ..core import CypherSuiteError

log = logging.getLogger(__name__)


class JobRunner(QObject):
    """Runs a function on the thread pool and calls back on the UI thread.

    The private signals are emitted from the worker thread and received by
    this object, which lives on the UI thread, so Qt queues the callbacks
    onto the UI thread for us.
    """

    busy_changed = Signal(bool, str)
    _succeeded = Signal(int, object)
    _failed = Signal(int, str)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._pool = QThreadPool.globalInstance()
        self._callbacks: dict[int, tuple[Callable[[Any], None], Callable[[str], None]]] = {}
        self._next_id = 0
        self._succeeded.connect(self._on_succeeded)
        self._failed.connect(self._on_failed)

    @property
    def busy(self) -> bool:
        return bool(self._callbacks)

    def run(
        self,
        work: Callable[[], Any],
        on_done: Callable[[Any], None],
        on_error: Callable[[str], None],
        status: str,
    ) -> None:
        job_id = self._next_id
        self._next_id += 1
        self._callbacks[job_id] = (on_done, on_error)
        self.busy_changed.emit(True, status)
        self._pool.start(lambda: self._execute(job_id, work))

    def _execute(self, job_id: int, work: Callable[[], Any]) -> None:
        try:
            result = work()
        except CypherSuiteError as exc:
            self._failed.emit(job_id, str(exc))
        except MemoryError:
            self._failed.emit(job_id, "Not enough memory. Try lower KDF memory settings.")
        except OSError as exc:
            self._failed.emit(job_id, f"Couldn't read or write the file: {exc.strerror or exc}")
        except Exception as exc:
            log.exception("Unexpected error in background job")
            self._failed.emit(job_id, f"Unexpected error: {exc!r}")
        else:
            self._succeeded.emit(job_id, result)

    def _on_succeeded(self, job_id: int, result: object) -> None:
        on_done, _ = self._finish(job_id)
        on_done(result)

    def _on_failed(self, job_id: int, message: str) -> None:
        _, on_error = self._finish(job_id)
        on_error(message)

    def _finish(self, job_id: int):
        callbacks = self._callbacks.pop(job_id)
        if not self._callbacks:
            self.busy_changed.emit(False, "")
        return callbacks
