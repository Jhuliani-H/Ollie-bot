"""The JobRunner interface and its FastAPI background-task implementation.

Where this sits: the upload endpoint hands each new analysis to a JobRunner
and returns 202 right away; the job then runs the pipeline (pipeline.py).

Why an interface: today the work runs inside the web server process, using
FastAPI's background tasks. For production you'd use a queue (e.g. Redis)
and separate worker processes, so a slow LLM can't tie up the web server and
jobs survive restarts. That change means writing one new class (e.g.
``RedisJobRunner.submit`` pushes to a queue) and returning it from
``get_job_runner`` in main.py; the endpoint code stays the same. A queue must
then also carry the optional visual capture (page snapshot and screenshot).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import TYPE_CHECKING

from fastapi import BackgroundTasks

if TYPE_CHECKING:  # only for type hints; avoids importing the whole pipeline here
    from app.pipeline import VisualCapture

# The function that does the work: job(analysis_id, raw_eml, visual=None) -> None.
JobFunction = Callable[..., None]


class JobRunner(ABC):
    """Something that runs an analysis job later, outside the HTTP request."""

    @abstractmethod
    def submit(self, analysis_id: str, raw_eml: bytes, visual: VisualCapture | None = None) -> None:
        """Schedule the analysis. Must return quickly; the work happens elsewhere.

        Args:
            analysis_id: The id already stored with status "queued".
            raw_eml: The uploaded bytes. Kept in memory only, never written to disk.
            visual: The extension's optional capture of the message (snapshot and
                screenshot), also kept in memory only.
        """


class BackgroundTaskJobRunner(JobRunner):
    """Runs the job with FastAPI BackgroundTasks: after the 202 response is sent, in a worker thread.

    Limitation: jobs live in the server's memory, so a restart loses queued
    jobs (they are marked "interrupted" at the next startup, see db.py).
    """

    def __init__(self, background_tasks: BackgroundTasks, job: JobFunction) -> None:
        self._tasks = background_tasks
        self._job = job

    def submit(self, analysis_id: str, raw_eml: bytes, visual: VisualCapture | None = None) -> None:
        """Queue the job to run once the response has been sent."""
        self._tasks.add_task(self._job, analysis_id, raw_eml, visual=visual)


class InlineJobRunner(JobRunner):
    """Runs the job immediately, in the caller's thread. Handy for scripts and debugging."""

    def __init__(self, job: JobFunction) -> None:
        self._job = job

    def submit(self, analysis_id: str, raw_eml: bytes, visual: VisualCapture | None = None) -> None:
        """Run the job now and return when it is finished."""
        self._job(analysis_id, raw_eml, visual=visual)
