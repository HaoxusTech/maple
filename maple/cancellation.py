"""Finish shared storage operations before propagating caller cancellation."""

import asyncio
from functools import wraps


async def finish_on_cancel(awaitable):
    task=asyncio.ensure_future(awaitable)
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        while not task.done():
            try: await asyncio.shield(task)
            except asyncio.CancelledError: pass
            except Exception: break
        if not task.cancelled():
            try: task.result()
            except BaseException: pass
        raise


def finish_shared_operation(method):
    @wraps(method)
    async def wrapped(*args,**kwargs):
        return await finish_on_cancel(method(*args,**kwargs))
    return wrapped
