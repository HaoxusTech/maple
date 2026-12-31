# Scheduled work

A fixed message uses scheduled `say`. For work that
needs a fresh check later, MW schedules the MCP action `delegate`.

```json
{
  "task": "Check the current signup list and divide the $40 rehearsal room fee among the people signed up. Report each person’s share.",
  "cron": "0 17 * * 5",
  "repeat": true,
  "timezone": "America/Toronto",
  "confirmation": "I’ll check the signup list every Friday at 5 pm and tell you each person’s share."
}
```

For one schedule, MW can include a separate `confirmation` in the timed
call. The host sends that setup message only on successful registration
and removes it from the saved job. The future content or worker instruction
runs at the requested time. A successful setup reply ends the chat turn.
A confirmation closes a single delivery. If a batch combines it with
another say or delegate, return a tool error for those calls before
dispatch. MW can then submit the intended work within the request budget.
For several schedules, omit setup replies on the individual calls. Register
the distinct messages and times together, then check every receipt before
giving one answer. The original private thread supplies the destination.

Timing controls when work starts. For an observation starting now, put
its duration in the task and omit start timing. For a countdown use
`delay_seconds`. For a clock time, supply local calendar fields directly
in `cron`. A cron expression without
`repeat: true` runs once. The default time zone comes from the verified
profile. Each recurring match uses local wall time. Skip nonexistent minutes
and run an ambiguous wall minute once.

InkBox scans PostgreSQL at startup and at seconds 09, 19, 29, 39, 49 and
59. It pages through overdue work and the next 11 seconds in batches of 32.
Local registrations, edits and resume wake the scanner between ticks. A
timer sleeps until the deadline without holding a worker or connection.
Overlapping scans share the timer by schedule sequence. On restart the
database supplies the pending work again.

For fixed messages, InkBox verifies the owner and opens or shares the
thread's normal audited Slack sender. It needs no Sandbox. The database
claim at delivery time prevents an edited or cancelled timer from sending.
Timer wakeup, claim, HTTP submission and delivery confirmation are distinct
events. Match timing logs by sequence and Unix milliseconds. Slack pacing,
host load and network delay can still affect delivery.
Scheduled calculations use the shared coding capacity.
The original user, principal,
channel and thread must still match. A unique successor record claims each
occurrence and stores the next due time. If late, run one overdue occurrence
and resume at the next future match. If dispatch fails after a claim, the
system does not blindly replay it. Recovery after such failure remains open.

For the example above, registration creates one recurring job. It starts
no worker. Each Friday at 5 pm local time the host claims that occurrence
and sends CW the task, original request and latest thread. CW reads the
current roster. A change from 16 to 20 people changes the result from
$2.50 to $2 per person. If no count is available, ask for it. The scheduled
time is the start of the check. The answer follows once the check finishes.
MW receives the worker outcome and replies in the originating thread.
Registration, a completed worker turn and delivery are separate evidence.
Live schedule changes and interrupted-claim recovery still need qualification. No additional provider or external queue is required.

## Review, move or cancel

MW can inspect the verified person’s pending work across threads in their
private conversation with `jobs()`. Read the next page with `jobs(after=next)`
when needed. Use `steer(job=…, content=…)` for exact text or
`steer(job=…, task=…)` for work at delivery. Either can replace the other.
Use `steer(job=…, skip_next=true)` to omit the next delivery without
changing the underlying appointment. A relative timer keeps
its original deadline even when edited shortly before delivery. Use `steer(job=…, cron=…)` to move a schedule or
`steer(job=…, cancel=true)` to stop it. Supply replacement text and new timing in one
`steer` call to replace both together. Invalid timing leaves the entire
job untouched. A move preserves the destination, and retains the task,
zone and recurrence unless explicitly changed. A relative delay runs once.

The thread board follows a schedule through each edit or occurrence.
A pending action carries the current job reference and UTC deadline.
A closed action has no next run. Cancellation and a claimed final run
both close a schedule, so inspect delivery and worker outcomes separately.
The reference identifies exactly one pending revision. Dispatch, editing
and cancellation compete for the same unique successor. If another action
won, inspect jobs again. Do not claim that a running action was cancelled.
A user can still steer an active worker with `steer(change=…)`.

## R12 regression

A fixed message may use the active thread’s verified sender without taking
the chat lock. Check the principal, pause state and unique claim first. Keep
the sender alive until the delivery finishes. The PostgreSQL test
`test_timer_with_unfinished_initial_reply` holds the first reply open,
registers a one-second timer and replays the due record twice. It must
capture exactly one message before releasing the initial reply.

## R13 regression

Use isolated sockets and a disposable database.
Set `MAPLE_TEST_ROSTER_DIR` to a disposable directory mounted inside the
worker’s private workspace. Run the opt-in choir test with real MW and CW.
The test advances time to two Fridays. Verify there is no dispatch on setup,
none a second early and one per due time despite repeating the same tick.
Judge the two replies by meaning against 16 and 20 signups ($2.50 and $2).
The test captures replies before Slack. It cannot establish live delivery.

## Calendar actions

A personal calendar is available without configuration. Apply the
[idempotent action migration](../../config/action-log-postgres.sql) for the
event and schedule indexes. Build the runtime with its pinned MCP dependencies.

| MCP action | Effect |
| --- | --- |
| `calendar_list` | Return personal and published reference calendars with source and coverage. |
| `calendar_query` | Search a date range, including events already in progress. The end is exclusive. Follow `next_offset` for another page. Only personal events count as busy. |
| `calendar_save` | Create with a title and local start. Modify with the event and revision from a query. An original occurrence date and new start move just that instance. |
| `calendar_delete` | Remove an event by ID and revision. Supplying the original occurrence date skips just that instance. |
| `say` or `delegate` | Use `event` with signed `offset_minutes` instead of cron or a countdown. A value of −60 schedules one hour before each occurrence. |

Wall times stay in the event's IANA zone. A nonexistent local start is
rejected. Recurrence skips nonexistent wall times and uses the first
occurrence of a repeated wall time. Relative notice is elapsed time.
A changed event and its pending jobs commit together. Claims and edits
compete for the same schedule revision. A claimed dispatch cannot be recalled.
Changing a series keeps exceptions on dates still in the new series.
The original thread remains the destination. A pending fixed message keeps
its text when the event moves. Prefer relative wording.

### Optional published dates

An authorized plugin publisher supplies dated snapshots. For example, to
convert a vetted Syrup `exchange-sessions/v1` document, run
`python scripts/prepare_exchange_calendar.py sessions.json --covered-from 2030-03-01 --source "Dated fixture"`.
Set `MAPLE_CALENDAR_FEEDS` in InkBox to an operator-controlled, read-only
JSON file containing the output. The mount must be outside the Sandbox.
Other plugins can publish the same format. The file maps installed plugin
IDs to arrays of named calendars. Each includes a source, time zone,
inclusive coverage dates and a map from session dates to local event times.
No live provider, external subscription or Google account is configured.

The model sees the titles of available calendars for the active profile.
A calendar lookup imports their dates. Replace the whole
file atomically to revise dates. The existing schedule loop detects updates
for prior readers. A plugin supplies all confirmed dates inside its coverage.
Outside it the calendar reports a gap. Links waiting beyond coverage resume
when the publisher supplies additional dates. Removing a source stops new
imports. Previously published dates remain available through their stated
coverage. To withdraw dates, publish a corrected snapshot.

### Reproduce locally

Use the dedicated loopback PostgreSQL fixture described in
[the test module](../../tests/test_slack_receipts_postgres.py).
With `MAPLE_TEST_PG_ADMIN` set to that disposable database, run
`PYTHONPATH=.:tests python -m unittest -v test_calendar` on Linux.
The fixture uses PostgreSQL, the MCP SDK, a controlled clock, a scripted
model for the repeatable chat check and a local sender. It never contacts
Slack. Verify live conversational behavior separately.
