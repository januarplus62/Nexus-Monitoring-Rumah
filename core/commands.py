"""Safe subprocess execution: argument lists only (never a shell), timeouts,
and a clear error when a tool is not installed."""
from __future__ import annotations

import asyncio
import json
import shutil
from dataclasses import dataclass
from typing import Any


class CommandError(RuntimeError):
    pass


class CommandNotFound(CommandError):
    pass


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


async def _reap(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    try:
        await asyncio.wait_for(proc.wait(), 5)
    except asyncio.TimeoutError:
        pass


async def run_command(*args: str, timeout: float = 10.0, check: bool = True) -> CommandResult:
    binary = shutil.which(args[0])
    if not binary:
        raise CommandNotFound(f"{args[0]} not installed")
    proc = await asyncio.create_subprocess_exec(binary, *args[1:], stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except asyncio.TimeoutError:
        await _reap(proc)
        raise CommandError(f"{' '.join(args)} timed out after {timeout}s") from None
    except BaseException:
        # cancelled from outside (job timeout, adapter timeout, shutdown): never leave an orphan process
        await asyncio.shield(_reap(proc))
        raise
    result = CommandResult(proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace"))
    if check and result.returncode != 0:
        raise CommandError(f"{' '.join(args)} failed (rc={result.returncode}): {result.stderr.strip()[:300]}")
    return result


async def run_json(*args: str, timeout: float = 10.0) -> Any:
    text = (await run_command(*args, timeout=timeout)).stdout.strip()
    return json.loads(text) if text else []
