"""Asyncio periodic job scheduler with per-job failure isolation.

Each job runs in its own task with a timeout. An exception or timeout in one
job is recorded and logged; other jobs (local monitoring in particular) keep
running. Consecutive failures trigger exponential backoff up to max_backoff.
"""
from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

log = logging.getLogger("nexus.scheduler")

JobFunc = Callable[[], Awaitable[Any]]


@dataclass
class Job:
    name: str
    func: JobFunc
    interval: float
    timeout: float
    max_backoff: float
    run_count: int = 0
    failure_count: int = 0
    consecutive_failures: int = 0
    last_run: float | None = None
    last_success: float | None = None
    last_error: str | None = None
    last_duration: float | None = None
    running: bool = False
    task: asyncio.Task | None = field(default=None, repr=False)
    wake: asyncio.Event | None = field(default=None, repr=False)
    revived: int = 0

    def status(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "interval": self.interval,
            "run_count": self.run_count,
            "failure_count": self.failure_count,
            "consecutive_failures": self.consecutive_failures,
            "last_run": self.last_run,
            "last_success": self.last_success,
            "last_error": self.last_error,
            "last_duration": self.last_duration,
            "active": self.task is not None and not self.task.done(),
            "revived": self.revived,
        }


class Scheduler:
    def __init__(self) -> None:
        self._jobs: dict[str, Job] = {}
        self._started = False

    def add_job(self, name: str, func: JobFunc, interval: float, timeout: float | None = None,
                max_backoff: float = 300.0) -> Job:
        if name in self._jobs:
            raise ValueError(f"job already registered: {name}")
        if interval <= 0:
            raise ValueError("interval must be positive")
        job = Job(name, func, float(interval), float(timeout or max(interval, 1.0)), float(max_backoff))
        self._jobs[name] = job
        if self._started:
            job.task = asyncio.create_task(self._loop(job), name=f"job:{name}")
        return job

    def has_job(self, name: str) -> bool:
        return name in self._jobs

    async def run_once(self, name: str) -> bool:
        job = self._jobs[name]
        return await self._execute(job)

    async def _execute(self, job: Job) -> bool:
        job.running = True
        job.last_run = time.time()
        start = time.monotonic()
        try:
            await asyncio.wait_for(job.func(), timeout=job.timeout)
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            self._fail(job, f"timeout after {job.timeout:.0f}s")
            return False
        except Exception as exc:  # isolate failures per job
            self._fail(job, f"{type(exc).__name__}: {exc}")
            log.exception("job failed", extra={"ctx": {"job": job.name}})
            return False
        finally:
            job.running = False
            job.last_duration = round(time.monotonic() - start, 4)
            job.run_count += 1
        job.consecutive_failures = 0
        job.last_success = time.time()
        job.last_error = None
        return True

    def _fail(self, job: Job, msg: str) -> None:
        job.failure_count += 1
        job.consecutive_failures += 1
        job.last_error = msg
        log.warning("job %s failed: %s", job.name, msg)

    def _next_delay(self, job: Job) -> float:
        if job.consecutive_failures == 0:
            return job.interval
        return min(job.interval * (2 ** min(job.consecutive_failures, 10)), max(job.max_backoff, job.interval))

    async def _loop(self, job: Job) -> None:
        job.wake = asyncio.Event()
        while True:
            job.wake.clear()
            await self._execute(job)
            try:
                await asyncio.wait_for(job.wake.wait(), timeout=self._next_delay(job))
            except asyncio.TimeoutError:
                pass

    def trigger(self, name: str) -> bool:
        """Run a job as soon as possible (ends its current wait). Never runs it twice at once:
        a running job is simply re-run right after it finishes. Returns False for an unknown job."""
        job = self._jobs.get(name)
        if job is None or job.task is None or job.task.done() or job.wake is None:
            return False
        job.wake.set()
        return True

    def dead_jobs(self) -> list[str]:
        """Jobs whose loop task ended although the scheduler is running (should never happen)."""
        if not self._started:
            return []
        return [j.name for j in self._jobs.values() if j.task is None or j.task.done()]

    def revive(self, name: str) -> bool:
        job = self._jobs[name]
        if not self._started or (job.task is not None and not job.task.done()):
            return False
        if job.task is not None and not job.task.cancelled() and job.task.exception() is not None:
            log.error("job loop %s had died: %r", name, job.task.exception())
        job.revived += 1
        job.task = asyncio.create_task(self._loop(job), name=f"job:{name}")
        return True

    def job(self, name: str) -> Job | None:
        return self._jobs.get(name)

    async def start(self) -> None:
        if self._started:
            return
        self._started = True
        for job in self._jobs.values():
            job.task = asyncio.create_task(self._loop(job), name=f"job:{job.name}")
        log.info("scheduler started with %d jobs", len(self._jobs))

    async def stop(self) -> None:
        self._started = False
        tasks = [j.task for j in self._jobs.values() if j.task]
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for j in self._jobs.values():
            j.task = None
        log.info("scheduler stopped")

    def status(self) -> list[dict[str, Any]]:
        return [j.status() for j in self._jobs.values()]
