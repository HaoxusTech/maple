"""Bounded, lossless framing for untrusted server-sent model events.

This is not an audit classifier. Returned bytes and fields can contain hidden
reasoning or other sensitive content and must not be recorded before a trusted
classifier has decided what may be captured.
"""

from dataclasses import dataclass

_MAX_LINES = 4096


@dataclass(frozen=True,repr=False)
class ResponseFrame:
    """Exact frame bytes and decoded fields in their original order."""

    raw: bytes
    fields: tuple
    comments: tuple

    def __repr__(self):
        return '<ResponseFrame: unclassified>'


class ResponseFrameError(ValueError):
    """The stream cannot be safely framed; the error contains no input bytes."""


class ResponseFrames:
    """Frame SSE lines without assuming HTTP chunks are event boundaries."""

    def __init__(self, *, max_frame_bytes=8 * 1024 * 1024):
        if type(max_frame_bytes) is not int or not 1 <= max_frame_bytes <= 8 * 1024 * 1024:
            raise ValueError('A bounded positive frame limit is required')
        self.limit=max_frame_bytes
        self.buffer=bytearray(); self.scan=0; self.line_start=0; self.lines=[]
        self.first_line=True; self.closed=False

    def _fail(self, message):
        self.closed=True; self.buffer.clear(); self.lines.clear()
        raise ResponseFrameError(message)

    def feed(self, chunk):
        if self.closed: raise ResponseFrameError('The response stream is closed')
        if not isinstance(chunk,bytes): self._fail('Response chunks must be bytes')
        # HTTP callers can split a larger read before feeding it. This also
        # bounds temporary allocation before a delimiter can be inspected.
        if len(chunk)>self.limit: self._fail('Response chunk exceeds the configured limit')
        self.buffer.extend(chunk)
        return self._drain(final=False)

    def finish(self):
        if self.closed: raise ResponseFrameError('The response stream is closed')
        frames=self._drain(final=True)
        if self.buffer: self._fail('Response stream ended with an incomplete frame')
        self.closed=True
        return frames

    def _frame(self, end):
        raw=bytes(self.buffer[:end]); fields=[]; comments=[]
        try:
            for start,stop,strip_bom in self.lines:
                line=bytes(self.buffer[start:stop])
                if strip_bom and line.startswith(b'\xef\xbb\xbf'): line=line[3:]
                if line.startswith(b':'):
                    comments.append(line[1:].decode('utf-8'))
                    continue
                name,separator,value=line.partition(b':')
                if separator and value.startswith(b' '): value=value[1:]
                fields.append((name.decode('utf-8'),value.decode('utf-8')))
        except UnicodeError:
            self._fail('Response frame is not valid UTF-8')
        del self.buffer[:end]
        self.scan=self.line_start=0; self.lines=[]
        return ResponseFrame(raw,tuple(fields),tuple(comments))

    def _drain(self, *, final):
        frames=[]
        while self.scan<len(self.buffer):
            byte=self.buffer[self.scan]
            if byte not in (10,13):
                self.scan+=1
                if self.scan>self.limit: self._fail('Response frame exceeds the configured limit')
                continue
            if byte==13 and self.scan+1==len(self.buffer) and not final: break
            end=self.scan+1
            if byte==13 and end<len(self.buffer) and self.buffer[end]==10: end+=1
            if end>self.limit: self._fail('Response frame exceeds the configured limit')
            line=bytes(self.buffer[self.line_start:self.scan])
            strip_bom=self.first_line
            if strip_bom and line.startswith(b'\xef\xbb\xbf'): line=line[3:]
            self.first_line=False
            if not line:
                frames.append(self._frame(end))
            else:
                if len(self.lines)>=_MAX_LINES: self._fail('Response frame has too many lines')
                self.lines.append((self.line_start,self.scan,strip_bom))
                self.scan=self.line_start=end
        if len(self.buffer)>self.limit: self._fail('Response frame exceeds the configured limit')
        return tuple(frames)
