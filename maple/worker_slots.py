"""Bound the number of live Codex processes owned by one deployment."""

import asyncio


DEFAULT_CW = 5


class WorkerSlots:
    """Serialize admission and retain each slot until teardown is confirmed."""

    def __init__(self, limit=DEFAULT_CW):
        if type(limit) is not int or limit < 1:
            raise ValueError('CW must be a positive integer')
        self.limit = limit
        self._owners = {}
        self._admission = asyncio.Lock()

    async def claim(self, entry, retire, *, owner=None):
        """Take a slot or return False when all existing work must continue."""
        task = asyncio.current_task() if owner is None else owner
        async with self._admission:
            if task in self._owners:
                raise RuntimeError('A worker task already owns a slot')
            if len(self._owners) >= self.limit:
                for owner, previous in tuple(self._owners.items()):
                    await retire(owner, previous)
                    if len(self._owners) < self.limit:
                        break
            if len(self._owners) >= self.limit:
                return False
            self._owners[task] = entry
            return True

    def release(self, task):
        self._owners.pop(task, None)

    def touch(self, task):
        if task in self._owners:
            self._owners[task] = self._owners.pop(task)

    def contains(self, task):
        return task in self._owners
