"""Bridge an authorized terminal to one audited native worker connection.

The caller authenticates the principal and places this bridge in the trusted
boundary. This module is not a listener, login mechanism, or deployment entrypoint.
"""

import asyncio
import base64
import os
import termios
import tty

from .agent import UncertainDelivery


class TerminalHistoryUnavailable(RuntimeError):
    """The retained terminal stream cannot reconstruct the native screen."""


async def _ready(fd, *, write=False):
    loop=asyncio.get_running_loop()
    ready=loop.create_future()
    add=loop.add_writer if write else loop.add_reader
    remove=loop.remove_writer if write else loop.remove_reader
    def wake():
        if not ready.done(): ready.set_result(None)
    add(fd,wake)
    try: await ready
    finally: remove(fd)


async def _write_all(fd,content):
    remaining=memoryview(content)
    while remaining:
        try: count=os.write(fd,remaining)
        except BlockingIOError:
            await _ready(fd,write=True)
            continue
        if count<=0: raise OSError('Terminal output closed')
        remaining=remaining[count:]


def _size(fd):
    size=os.get_terminal_size(fd)
    if not 20<=size.columns<=500 or not 5<=size.lines<=200:
        raise ValueError('Terminal must be between 20x5 and 500x200')
    return size.columns,size.lines


def _replay_status(status,generation,minimum_end):
    if status['generation']!=generation or status['end']<minimum_end:
        raise UncertainDelivery('Native terminal changed during attachment')
    if status['start']!=0:
        raise TerminalHistoryUnavailable('Native terminal history has expired; the screen cannot be restored safely')
    if status['error'] is not None or status['output_complete']:
        raise UncertainDelivery('Native terminal output is unavailable')
    return status


async def _finish_io(operation):
    """Finish an audited worker operation before propagating cancellation."""
    task=asyncio.create_task(operation)
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        while not task.done():
            try: await asyncio.shield(task)
            except asyncio.CancelledError: continue
            except Exception: break
        if not task.cancelled(): task.result()
        raise


async def run_terminal_bridge(worker,input_fd,output_fd,correlation,*,ready=None,expected_session=None):
    """Forward raw keys and output once; the caller must authorize this session.

    A closed input or native terminal ends the bridge. An uncertain write is
    never replayed. Do not forward keys until the output retained after the
    input lease and resize has been replayed, and refuse
    attachment if its beginning has expired. This snapshot is not a native
    redraw-completion barrier.
    """
    if (type(input_fd) is not int or type(output_fd) is not int
            or not os.isatty(input_fd) or not os.isatty(output_fd)
            or os.fstat(input_fd).st_rdev!=os.fstat(output_fd).st_rdev
            or not isinstance(correlation,str) or not correlation
            or ready is not None and (not isinstance(ready,asyncio.Event) or ready.is_set())):
        raise ValueError('One local terminal and a correlation are required')
    original=termios.tcgetattr(input_fd)
    blocking=os.get_blocking(output_fd)
    size=_size(input_fd)
    lease=None; tasks=[]; raw_entered=False
    try:
        # Take ownership before waiting on the worker, so input typed while
        # connecting cannot be left for the caller's shell on failure.
        raw_entered=True
        tty.setraw(input_fd,termios.TCSANOW)
        os.set_blocking(output_fd,False)
        async def prepare():
            nonlocal lease
            initial=await worker.terminal_status(correlation)
            if initial['error'] is not None or initial['output_complete']:
                raise UncertainDelivery('Native terminal output is unavailable')
            generation=initial['generation']
            lease=(await worker.terminal_attach(generation,correlation) if expected_session is None else
                   await worker.terminal_attach(generation,correlation,expected_session=expected_session))
            status=_replay_status(await worker.terminal_status(correlation),generation,initial['end'])
            await lease.resize(*size)
            status=_replay_status(await worker.terminal_status(correlation),generation,status['end'])
            return generation,status
        generation,status=await _finish_io(prepare())
        caught_up=asyncio.Event()
        if status['end']==0:
            caught_up.set()
            if ready is not None: ready.set()

        async def read_input():
            await caught_up.wait()
            while True:
                await _ready(input_fd)
                try: data=os.read(input_fd,65536)
                except BlockingIOError: continue
                if not data: return
                await _finish_io(lease.write(data))

        async def write_output():
            offset=status['start']
            while True:
                chunk=await _finish_io(worker.terminal_read(generation,offset,correlation))
                if chunk['error'] is not None: raise UncertainDelivery('Native terminal output failed')
                await _write_all(output_fd,base64.b64decode(chunk['data'],validate=True))
                offset=chunk['next']
                if chunk['eof']: return
                if offset>=status['end']:
                    caught_up.set()
                    if ready is not None: ready.set()

        async def resize():
            previous=size
            while True:
                await asyncio.sleep(.25)
                try: current=_size(input_fd)
                except ValueError: continue  # A minimized terminal may temporarily report zero dimensions.
                if current!=previous:
                    await _finish_io(lease.resize(*current))
                    previous=current

        tasks=[asyncio.create_task(read_input()),asyncio.create_task(write_output()),asyncio.create_task(resize())]
        done,_=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
        for task in done: task.result()
    finally:
        async def cleanup():
            for task in tasks: task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
            try:
                if lease is not None: await lease.close()
            finally:
                try: os.set_blocking(output_fd,blocking)
                finally:
                    if raw_entered:
                        # Discard unread keys when restoring the terminal; they
                        # were not confirmed by the native session.
                        termios.tcsetattr(input_fd,termios.TCSAFLUSH,original)
        owner=asyncio.current_task(); cancellations=owner.cancelling()
        cleaning=asyncio.create_task(cleanup())
        while not cleaning.done():
            try: await asyncio.shield(cleaning)
            except asyncio.CancelledError: continue
            except Exception: break
        cleaning.result()
        if owner.cancelling()>cancellations: raise asyncio.CancelledError
        if lease is not None and lease.failed and not owner.cancelling():
            raise UncertainDelivery('Terminal input was not confirmed; do not replay it')
