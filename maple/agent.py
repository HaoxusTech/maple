"""The native runtime interface for worker agents; each coding agent derives a runtime.

The Slack bridge, live viewer and serial broker socket use only this surface. A
runtime owns its agent's protocol, packaging and qualification, and translates
its native signals into the event vocabulary below. Task reasoning stays in the
worker; the chat agent supports communication without routing user requests.
"""

import abc
import importlib


class NativeError(RuntimeError):
    pass


class UncertainDelivery(NativeError):
    """A request may have reached the native agent; durable governed retry is required."""


class ControlRefused(NativeError):
    """A native control was refused before its effect was attempted."""


class InputDeferred(NativeError):
    """The worker deferred an input before attempting its effect."""


class Unsupported(NativeError):
    """The runtime lacks an optional operation; the harness offers no substitute path."""


# Events the harness consumes from `events` as (name, params) pairs; it ignores
# any other event a runtime publishes. The names keep the shape the harness
# already consumes; other runtimes translate into them.
TURN_STARTED = "turn/started"      # {"turn": {"id": ...}}
TURN_COMPLETED = "turn/completed"  # {"turn": {"id": ..., "status": ..., "error": ...}}
# {"turnId": ..., "item": {"type": "agentMessage", "phase": "final_answer", "text": ...}}; the
# final_answer phase settles the turn's work message and feeds the chat agent's result reply.
ITEM_COMPLETED = "item/completed"
PROMPT = "maple/prompt"         # {"token": ..., "method": ..., "params": ...}; see `pending`
ERROR = "maple/error"           # {"message": ...}
# The question method the harness answers. Its params hold 1 to 10 questions, each
# {"id", "header", "question", "options": [{"label", "description"}]} with options
# optional and an optional "multiSelect": true that a harness may ignore; `answer`
# then receives {"answers": {id: {"answers": [text]}}}. The harness reports any
# other method as unanswerable, and work stays paused; such params may hold a
# "reason", a short text the harness shows.
QUESTION = "item/tool/requestUserInput"

# The results of `clear`, which chat shows, so they name no runtime.
CLEARED = "Started a fresh native conversation in the same worktree."
RECORDS_KEPT = " Records of earlier conversations were not all removed; details are in the service log."

# Optional operations a runtime declares in `capabilities`.
SCRIPTS = "scripts"        # `native_input` speaks maple-native-control/1 for tracked scripts.
EXTENSIONS = "extensions"  # `install_extensions` and `list_extensions` use the agent's native mechanism.
# Qualification shows that chat typed during a turn can join that turn, so the Slack
# bridge binds such chat to the running turn when no later turn starts.
JOINS_TURN = "joins_turn"

# Runtime name -> "module:class". Imported lazily, so core loads no unused agent.
RUNTIMES = {"codex": "maple.live:NativeSession"}


class NativeAgent(abc.ABC):
    """One live native agent TUI for one principal.

    Runtimes are constructed as `(binary, worktree, state, native_home, *,
    resume=None)`; `resume` names the native conversation to reopen. Harness-
    visible state: `directory` (private runtime state), `terminal` (the
    `maple.tui.Terminal` that supervises the TUI), `thread` (the displayed
    native conversation), `ready` and `failure`, `busy`, `pending` (open native
    questions by token, each a dict with `method`, `params` and `claimed`) and
    `events` (an asyncio queue of vocabulary events).

    These texts reach chat: the messages of NativeError, its subclasses
    included, dialog reasons, ERROR messages, the error of TURN_COMPLETED,
    `failure`, and the results of `stop`, `clear` and `answer`. A runtime
    writes its own without a word of `names`. The bridge checks each of them
    before it posts, also a turn error that a runtime forwards from its native
    protocol. `label` is for the live web session and logs; chat never shows it.
    """

    name = None
    label = None  # Display name in the live web session and logs, such as "Codex".
    capabilities = frozenset()

    @property
    def names(self):
        """The words that identify this runtime in text, matched in any letter case; a runtime may declare its own."""
        return (self.label,)

    def content_lines(self, text):
        """The scrolling content of one screen text from `text()`, top to bottom, or None for an unknown layout.

        A pure function of the text with no I/O. Without a known layout, the
        bridge shows the screen's last lines without the lines that hold a name.
        """
        return None

    @classmethod
    @abc.abstractmethod
    def verify(cls, binary):
        """Refuse an executable that differs from this runtime's pinned release."""

    @abc.abstractmethod
    async def start(self):
        """Launch the native TUI in a supervised PTY with YOLO settings confirmed."""

    @abc.abstractmethod
    async def close(self):
        """Stop the native process and release the session lease."""

    @abc.abstractmethod
    async def send(self, text, correlation, *, expected_session=None):
        """Deliver conversational input; never answer a pending question."""

    async def session_identity(self):
        """Identify the currently attached native conversation."""
        raise Unsupported("The runtime does not expose a native session ID.")

    @abc.abstractmethod
    async def clear(self):
        """Clear the conversation with native semantics, keeping the worktree."""

    @abc.abstractmethod
    async def stop(self):
        """Request a native interrupt of the active turn."""

    @abc.abstractmethod
    async def answer(self, token, result):
        """Answer the pending native question identified by token."""

    @abc.abstractmethod
    def text(self):
        """The current rendered terminal text."""

    @property
    @abc.abstractmethod
    def busy(self):
        """True while a native turn runs."""

    async def native_input(self, action, thread):
        """Submit an action to the serialized native queue; requires SCRIPTS."""
        raise Unsupported("The runtime does not declare serialized scripts.")

    async def terminal_status(self):
        """Describe the runtime's native terminal for a trusted observer."""
        raise Unsupported("The runtime does not expose a native terminal.")

    async def thread_status(self):
        """Read the native session's current activity state."""
        raise Unsupported("The runtime does not expose native thread status.")

    async def terminal_read(self, generation, offset, wait):
        """Read a bounded native terminal segment for a trusted observer."""
        raise Unsupported("The runtime does not expose a native terminal.")

    async def terminal_write(self, generation, data):
        """Write native terminal bytes through a trusted, serialized input path."""
        raise Unsupported("The runtime does not expose native terminal input.")

    async def terminal_resize(self, generation, columns, rows):
        """Resize the native terminal through a trusted input path."""
        raise Unsupported("The runtime does not expose native terminal resizing.")


    def install_extensions(self, sources, record):
        """Reconcile declared extensions into the native home before start; requires EXTENSIONS.

        `sources` lists extension Git checkouts by absolute path, each optionally
        {"path": ..., "commit": ...} to require that commit. Each installs its
        pinned commit, the checkout's committed HEAD, through the agent's native
        mechanism; a submodule checkout must also match its superproject's
        committed gitlink. Uncommitted edits, ignored files and Git metadata never
        install. `record` is this runtime's private JSON record. The runtime holds
        the session owner lease while it changes the native home, so a running TUI
        makes it fail before any change, and it changes only what it installed.

        Returns {"record": ..., "outcomes": [...]}. A failed install does not raise:
        its entry is `failed` with nothing of it installed, or `installing` with an
        error when cleanup could not be confirmed. A declared source that cannot be
        pinned, exported or validated blocks every install and upgrade; recorded
        extensions that are no longer declared are still removed, and the outcomes
        name each one that stays. Raises, before any native change, for a held
        lease or an unusable record.
        """
        raise Unsupported("The runtime does not declare native extension install.")

    def list_extensions(self, record):
        """The record and the native extension catalog, read without any change; requires EXTENSIONS."""
        raise Unsupported("The runtime does not declare native extensions.")


def runtime(kind):
    """The runtime class for a configured agent name; an unknown name is a configuration error."""
    if kind not in RUNTIMES:
        raise ValueError(f"unsupported agent {kind!r}; supported: {', '.join(sorted(RUNTIMES))}")
    module, _, attribute = RUNTIMES[kind].partition(":")
    implementation = getattr(importlib.import_module(module), attribute)
    if not (isinstance(implementation, type) and issubclass(implementation, NativeAgent)
            and implementation.name == kind):
        raise TypeError(f"runtime {RUNTIMES[kind]} does not implement the {kind} native agent")
    return implementation


def create_agent(kind, binary, worktree, state, native_home, **options):
    """Verify the pinned executable, then construct the named runtime."""
    implementation = runtime(kind)
    implementation.verify(binary)
    return implementation(binary, worktree, state, native_home, **options)
