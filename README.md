# gc-runtime-rex

A [Gas City](https://github.com/gastownhall/gascity) runtime pack that runs
agent sessions in [Rex](https://www.superlogical.com/rex/docs) terminals, with
no tmux.

Each city gets one Rex session labelled `GC <city>`. Each Gas City session
gets its own tab. Open it in the Rex app to see the terminal or interact
with it. The pack never selects a session or focuses the app for you.

## Requirements

- macOS with a running, local [Rex](https://www.superlogical.com/rex/docs)
  server. Tested with `0.1.0-preview.21`, API revision 18. Rex must run as
  the same user as Gas City and see the same filesystem.
- Python 3.9 or later on the controller's `PATH`. No Python packages to
  install. On the tested Mac, `/usr/bin/python3` works with a minimal PATH.
- A Gas City build with `carrier.ops`, `idle-boundary`, `fs.host` and exec
  pack `program-status` support. For queued startup use a build that supports
  `proc.provision` with `proc.launch` and `input-outcome`. The split path was
  tested offline against a local 1.6.0 build. `1.4.2+local.1e27045d0` uses
  the legacy `start` path.
  Exec pack program status is tracked at
  [gastownhall/gascity#9243](https://github.com/gastownhall/gascity/pull/9243).

## Add it to a city

Import the checkout in the city root's `pack.toml`:

```toml
[imports.rex]
source = "/absolute/path/to/gc-runtime-rex"
```

Select the runtime in `city.toml`. Merge these settings into any existing
`[session]` and `[daemon]` tables:

```toml
[session]
provider = "rex"
# Optional: read OSC 7501 without using it for idle decisions yet.
program_status = "shadow"

[daemon]
session_reconciler = "legacy"
```

Gas City uses `peek` for its screen-based idle boundary. Once you have checked
that your program reports OSC 7501 states correctly, `program_status = "on"`
also lets eligible states inform idle decisions. An unrecognized or
unattributable status is not an idle verdict.

When the city selects the imported runtime by name (`provider = "rex"`),
Gas City puts the startup prompt in the start nudge even
if the program's prompt mode is `arg` or `flag`. RPP has no argv prompt
field. If you use a direct `exec:` path or a build without that named-pack
routing, set `prompt_mode = "none"` on every provider used with Rex that
needs a startup prompt. The pack's `nudge-fallback` declaration separately
opts into moving prompts that exceed Gas City's argv size limits to the
nudge.

## Startup and readiness

On split-capable builds, `provision` prepares the workspace and reserves the
name without starting a program. `launch` starts the agent and types nothing.
Gas City publishes both epochs and the instance token, handles startup dialogs
and host setup, then queues the first turn ahead of later messages. The queue
holds a turn if it cannot read the identity and drops a replaced launch's turn
as `stale-launch`. A successful launch alone does not establish delivery.

Set `ready_prompt_prefix` for a recognizable composer. A configured prefix
takes priority over `ready_delay_ms`. Without a prefix, a positive delay
sets the earliest send time. With neither hint the pack requires attributed
OSC `idle` or a noncanonical tty with bracketed paste enabled. Gas City's
default prompt metadata does not replace the original readiness policy.
The queued path checks readiness and an empty input area at least 400 ms
apart. Attributed `working` defers queued input. `blocked` vetoes input.

Without a prefix, the pack recognizes a blank screen or a complete OpenCode
input panel with empty input rows and `opencode` in `process_names`, in
addition to familiar prompt glyphs.
A ready tty alone does not make occupied text safe. An unfamiliar display,
a visible draft or a suggestion indistinguishable from typed input can hold
the turn until someone clears it. Plain captures cannot reveal hidden input.

For configured Codex `› `, Gemini `> ` and Claude `❯ ` prompts, the pack
checks a short list of known placeholder strings against Rex's styled VT
output. It requires an unchanged screen, the cursor at the start of input
and dim styling across the hint. It also recognizes Claude's inverse first
letter and Gemini's inverse blank with default secondary text colors. The
same words in normal or mixed text stay protected as a draft. Unknown hints
and older Rex servers that cannot supply the required styling and cursor
position cause the pack to defer the turn without typing.

**Gemini exception:** A draft with two leading spaces followed by the exact
text `Type your message or @path/to/file` can look identical to the empty
prompt. The first space is the cursor cell, the second is part of the hint.
This happens if you
move the cursor back to the start so it inverts the first space and a custom
theme renders the rest in RGB `(175, 175, 175)` or `(95, 95, 95)`. Rex reports
the rendered cells, not the input buffer. The pack can mistake that draft
for a placeholder, append a nudge and submit both.

On legacy builds or a failed handshake, `start` also attempts the first turn.
With no readiness signal it waits up to 15 seconds, or up to 60 seconds for a
configured delay, subject to Gas City's deadline. If the pack withholds the
turn, the tab stays open. Legacy gc can dismiss dialogs after `start` but
does not replay the text. Inspect the composer and read the stored reason
using the controller's socket and state-root settings:

```sh
GC_EXEC_CITY_PATH=/absolute/path/to/city \
  /absolute/path/to/gc-runtime-rex/assets/gc-runtime-rex \
  get-meta 'EXACT_SESSION_NAME' GC_STARTUP_DELIVERY_UNCONFIRMED
```

Resend only after checking the composer. Startup fails and rolls back
the block if the program exits before a required first turn can be sent.

## Server and state

The defaults use the real account home from the password database. `HOME` may
point at the city and does not affect Rex discovery. The pack uses the local
socket at `~/Library/Application Support/rex/server.sock`, and the CLI in the
Rex Server app installed by Rex. It never starts or stops the server. To use a
different local server or CLI, set these in the controller's environment:

| Variable | Meaning |
| --- | --- |
| `GC_REX_SOCKET` | Absolute path to an existing Rex Unix socket owned by the runtime user. No named or remote hosts. |
| `GC_REX_BIN` | Absolute path to the `rex` executable. The path may contain spaces. |
| `GC_EXEC_STATE_DIR` | Absolute path to a state root owned by the runtime user. If pre-created, use mode `0700`. Defaults to `~/.local/share/gc-runtime-rex`. Keep it consistent across processes serving the city. |
| `GC_REX_STRIP_ENV` | Set to `1` to strip all `REX_*` variables from the launched program, including ones added by session configuration. Off by default. |
| `GC_REX_MACHINE_ID` | Fallback UUID if the controller cannot get a native machine ID. Set it once per machine and keep it stable. |
| `GC_REX_EXITED_GRACE` | Whole seconds a tab stays after a listing first finds its program exited. Defaults to `300`, ten default patrols. `0` closes it on that listing, before Gas City can read its screen. Any other value that is not a whole number is ignored, with a note on stderr. |

With a managed supervisor, make these available to the supervisor itself
through its environment configuration. Setting them only in the launched
session's environment does not change pack operation targeting. Stop the
city's Rex terminals before switching its socket; keep the old mapping until
you have verified the original objects are gone. The pack refuses to use
stored IDs with a different socket.

The pack stores full Rex IDs and per-incarnation metadata in private files,
keyed by machine UUID and city path. The tab label is for display. The
launcher receives its environment through a mode-0600 named pipe, unlinks
it after reading, applies variables over the server's environment, and
unsets keys whose value is empty. An interrupted hand-off cannot leave the
config on disk. Put credentials in environment variables, not in the
launch command. The command runs through `/bin/sh` without a login shell.
An empty command opens an interactive `/bin/sh`.

Since Rex Server preview.23, terminals omit `REX_SESSION`. The launcher
uses `rex whoami --json` with auto-start disabled and checks both block and
session before accepting configuration. Older servers supply the session ID
directly. By default, the program inherits Rex's `REX_SERVER`, `REX_SESSION`,
and `REX_BLOCK` variables when the server supplies them. If you have installed
Rex integration or startup hooks for your programs, they may tell the program
about the terminal and how to drive Rex. A process running as you may be able
to use the local CLI to drive your other Rex sessions. `GC_REX_STRIP_ENV=1`
removes the inherited variables; it is not a permission boundary.

Access to protected macOS folders such as `~/Documents`, `~/Desktop`, and
`~/Downloads` depends on the privacy grants of the app macOS considers
responsible for Rex Server. A grant to Gas City or to the viewing app does
not grant access to the process in the terminal. Rex's local
`server.apple.privacy_status` method identifies the responsible executable.

`stop` closes the exact tab's block and drops its metadata. Gas City sends
it for a session it retires. When a program exits by itself, or you close
its tab in Rex, the tested version's legacy reconciler closes its own record
of the session without a `stop`, and never starts a pool worker's name
again. So `list-running` also cleans up under its prefix. Gas City runs it
on every patrol, and for `gc status` and `gc doctor`.

A tab whose program exited stays for `GC_REX_EXITED_GRACE` seconds after a
listing first finds it, then a later listing closes it and drops its
metadata. Gas City reads a dead session's screen on the patrol that finds
it dead, to tell a rate limit or a provider error from a crash. A status
listing can start the wait before that patrol, so keep the grace longer
than your longest patrol cycle. The tab's screen and exit status go when it
closes. Metadata for a tab you closed yourself is dropped by the next
listing, if the Rex server that created the tab is still the one running
and still has the city session. A name that another operation holds
is left for the next listing, and cleanup that fails or runs short of time
never fails the listing. A tab restored by a restarted server is left
alone, with its metadata. Rex can leave the city session empty after the
last tab closes. It can also disappear.
The pack recreates a missing city session on demand. Remove unused empty
city sessions in Rex if you reach its session limit. The pack will not
destroy a session wholesale: another client could add a tab between the
empty check and the destroy request. If Rex loses a window-create reply,
the pack releases the name and can reclaim the block on the next start or
stop if the launcher supplies a receipt. Receipt-less records expire after
eight seconds and are removed by the next start or stop. Without an ID the
pack cannot identify a leftover window. No launch config can be recovered
from an abandoned pipe. Lifecycle locks are per exact name and are retained
in the state root so a waiter cannot acquire a different inode.

A fresh start or provision refuses an occupied name with exit 73. `launch`
can fill a matching reservation; a fresh launch refuses a running agent.
A normal relaunch verifies ownership before replacing the block. `stop`
can release an unused reservation immediately. A nonfresh start or provision
can reclaim one after 128 seconds without a state update. This is a local
timeout, not a controller lease. If a controller died during creation, the
next nonfresh attempt checks the receipt and live process. A verified running
agent with a ready receipt keeps the name. A pending launcher can be cleaned
up without adopting a tab by label.

After a server restart, the pack will not drive a restored block with a
new server instance or a replacement child PID. It creates a fresh block
in a fresh city session instead. Rex restores saved sessions by default,
but a restored layout does not prove that its programs or every tab belong
to the pack. You may see two sessions labelled `GC <city>`; inspect the old
one before removing its tabs. If you tested a pre-release version keyed by
hostname, stop its sessions with that version before switching to this one.

## Input and retry recovery

`nudge`, `send-keys`, `interrupt` and `clear-scrollback` implement
`input-outcome`. Delivery exits 0. A typed refusal exits 80 with one JSON
line. A missing or dead box reports `gone`; an unreachable backend reports
`unavailable`. A lost reply after a possible key, interrupt or clear exits
1 because replay could cause a second action.

Before paste, a dialog or ambiguous draft reports `pending_interaction`.
Gas City backs off without charging an attempt. After a possible paste or
Enter, an uncertain result reports `unconfirmed`. The pack writes a digest
before paste and refuses identical retries across processes. Inspect the
tab and queue before intervening. An empty screen cannot prove an earlier
Enter failed.

If a guard withheld Enter, a different turn may proceed once the composer
is empty. For an uncertain submit, first reconcile the queued text against
the agent's history. Cancel any unwanted retry before explicitly sending
`interrupt` through the runtime. This sends Ctrl-C and may stop the program.
The pack still blocks identical retries until a different turn completes a
successful send. It then releases the interrupted digests, so an identical
reminder can be sent again. There is no per-message ID on the input wire.
At 16 retained digests the pack stops accumulating history and requires
intervention. One extra slot allows interrupt recovery. If that fills too,
stop and recreate the session after reconciling the queue.

Older state files may have `input_pending: true` or `"unsubmitted"` with no
digest. All text is ambiguous there. Inspect the program and reconcile or
remove the outstanding retry **before** using `interrupt`: a successful
interrupt clears a digest-less marker immediately. The empty-input guard
still applies. Do not delete the state file to bypass recovery.

## Limits

- Nudges check for visible menus, known dialogs, and OSC `blocked` before
  pasting and again after a 500 ms pause before Enter. An explicit
  `send-keys` or `interrupt` bypasses the dialog guard. The check and send
  are separate calls, and no screen matcher recognizes every dialog.
- A numbered row at the configured prompt blocks delivery even without an
  adjacent option. This also refuses a composer draft that starts with `1. `.
  A generic cursor still needs a neighbouring numbered option. Numbered
  transcript lines above the composer do not block delivery. Known dialogs
  use specific headings or multiple cues near the bottom of the capture.
  Unnumbered permission buttons and older single-key approvals may not be
  recognized unless the program reports OSC `blocked`.
- Large text is sent in
  UTF-8 chunks; with bracketed paste the program receives a paste group per
  chunk. Multiline or tabbed text requires bracketed paste. Canonical tty
  input is rejected for large messages rather than risking truncation.
  Literal ESC and other terminal controls are rejected. The post-paste
  check tolerates wrapping, trimmed line edges and blank lines. It accepts
  a single Claude or OpenCode collapsed paste label with the expected line
  count. A label cannot prove the underlying bytes. Changed text, multiple
  labels, clipped output and unfamiliar rendering can withhold Enter.
- Rex acknowledges that it queued input, not that the program read it. This
  carrier has no fenced input. Gas City refuses fenced requests. A human
  edit or a replacement between a check and a write can still race delivery.
  Open the tab in Rex for interactive access;
  the pack has no CLI `attach` op.
- Attachment uses the owner and size requests of the specific block. The
  app's subscriptions to every session are not treated as viewing every tab.
  Rex has no API for what a client is showing. A block's owner is a size
  claim, and the Mac app keeps its claim after you switch to another
  session. So a session reads as attached from the first time the app opens
  its tab, for as long as the app stays connected, and Gas City will not put
  it to sleep. A session whose tab was never opened reads as detached. An
  indeterminate read also keeps the session awake.
- Rex exposes timestamps for OSC reports but no last-output timestamp.
  Other activity is sampled at most once every 2 seconds and dated when
  the capture changes. Rex sends all scrollback on capture, even for a
  120-line peek or dialog check, so the cost rises with scrollback.
  Attachment and status reads do not wait for a capture or startup.
- Rex CLI requests have a two-second timeout and the controller reaps timed
  out groups. On an uncatchable controller kill, an already launched CLI
  can survive briefly under its own timeout. An arbitrary setup command
  has no such independent timer.
- Rex can retain an OSC record after a process exits or replaces itself.
  The pack checks the current process against the record, reports terminal
  exit separately, and retires a report on an observed program image change.
  An in-place `exec` to the same image cannot be distinguished through this
  API. The pack has no reconciler v2 inventory or server teardown operation.
- `fs.host` lets Gas City stage overlays, skills and MCP files and run its
  host setup commands. Keep tmux commands out of setup for this runtime.
  Rex closes terminal processes; programs detached from their terminal are
  outside that guarantee. With this legacy profile Gas City does not scan
  this runtime for leftovers.

## Tests

From the checkout, run the offline suite and the CLI checks with a fake Rex:

```sh
REX_AUTOSTART=0 python3 -B -m unittest
REX_AUTOSTART=0 python3 -B tests/acceptance.py --gc /path/to/gc --source /path/to/matching/gascity
```

Omit `--source` for just `runtime check` and `runtime conformance`. With
source, the runner also uses a Go overlay to run `TestRexPackQueue` against
gc's exec provider and poller with a private file store. It needs a matching
Go toolchain and cached dependencies. The CLI double provides a visible
prompt and models process status. These checks do not test a live Rex server.

`RPP-PROVISION-003` needs `observe.v1`, which this legacy-reconciler pack
does not declare. Direct tests and the queue test cover replacement instead.
The old `1e27045d0` checker fails `RPP-PROVISION-001` because it requires
`exec` after every successful `provision`. Its controller still uses `start`
with `carrier.ops`. Use a split-aware checker for the provision group.

## License

MIT. See [LICENSE](LICENSE).
