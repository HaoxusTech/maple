"""Create confirmed historical follow-ups in tests."""

import inspect


def confirm_followup(store, event_id, *, principal, result, correlation=None):
    if inspect.iscoroutinefunction(store.begin_followup):
        async def run():
            attempt = await store.begin_followup(event_id, principal=principal, correlation=correlation)
            return await store.confirm_followup(event_id, principal=principal, result=result,
                                                correlation=correlation, attempt=attempt)
        return run()
    attempt = store.begin_followup(event_id, principal=principal, correlation=correlation)
    return store.confirm_followup(event_id, principal=principal, result=result,
                                  correlation=correlation, attempt=attempt)
