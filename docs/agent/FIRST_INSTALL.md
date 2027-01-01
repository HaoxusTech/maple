# Start Maple from public source

This path is for an isolated Linux x86-64 development host and a disposable
Slack workspace. The development reviewer below approves every request and
performs **no governance assessment**. Use synthetic data and a dedicated test
app. Keep production credentials and other deployments off this host.

## Prepare a new workspace

Use a full Git clone of a release containing [first_install.py](../../scripts/first_install.py).
No private submodules, optional plugins or maintainer account are needed.
Use local Docker Engine with its default context, Python 3.12 and Git.
Run from the repository root. The first command checks the committed source and
Docker without provisioning anything. The second builds the pinned revision and
seeds a new persistent volume from the [workspace template](../../templates/deployment-workspace/AGENTS.md).

```sh
python3 -B -m scripts.first_install check
python3 -B -m scripts.first_install prepare mapledev
```

Choose an unused namespace. Save the printed **Sandbox** image ID as `$IMAGE` and keep
the namespace and volume name together. The build needs network access for
dependencies. Seeding runs offline. If preparation stops, preserve any volume
it created and inspect the failure before using a fresh namespace. An existing
volume blocks setup to protect prior work. No Slack connection has started.

The builder creates two images at the same commit. Only the InkBox deployment
image carries the read-only Git checkout. Its label `maple.sandbox-image`
identifies the matching runtime to pass as `--sandbox-image`. When upgrading,
prepare the replacement with that image ID and retain the old pair for rollback.
The host-run instructions below use the verified clean checkout as InkBox's
source. Restart from a clean matching revision after any update. Version
and implementation questions require no private GitHub credentials.

## Configure the trusted services

Use the same committed checkout on the host. On Ubuntu 24.04 install
`ca-certificates git python3-venv python3-aiohttp python3-pyte python3-yaml python3-pil poppler-utils`.
Use an operator-owned virtual environment outside Git, readable by the
service accounts. Activate it in each service shell.

```sh
python3 -m venv --system-site-packages "$VENV"
. "$VENV/bin/activate"
python3 -m pip install --only-binary=:all: --require-hashes \
  -r config/slack-sdk-qualification.txt -r config/audit-crypto-qualification.txt \
  -r config/postgres-qualification.txt -r config/web-http2-qualification.txt \
  -r config/mcp-qualification.txt
```

Use short absolute paths outside Git. Create separate private directories
(`0700`) for the administrator (`$ADMIN`), CheckBox (`$CHECK`) and InkBox
(`$INK` and `$INK/runtime`). Give each role its own non-root Linux identity.
Keep secret files owner-only (`0600`), without symlinks. Pass paths only.
Give InkBox access to the local Docker daemon, which conveys host administrator
privileges. Never mount that socket or credential directories into the Sandbox.

1. Provision PostgreSQL. As the administrator, put a dedicated admin connection
   URI in `$ADMIN/postgres.uri`. Use an explicit port and `sslmode=verify-full`
   for TCP. Bootstrap once into a new directory.

   ```sh
   python3 -m scripts.bootstrap_postgres --admin-secret-file "$ADMIN/postgres.uri" \
     --name mapledev --output-directory "$ADMIN/services"
   ```

   Securely transfer `audit_writer.uri` and `review.uri` to `$CHECK`, and
   `inkbox.uri` to `$INK`, owned by the respective service accounts. Keep
   admin and reader access separate.
2. Record the numeric CheckBox and InkBox UIDs as `$CHECK_UID` and `$INK_UID`.
   Reserve UID and GID 10000 for the Sandbox. Use a CheckBox-owned socket
   directory `$BUS` with mode `2750` and a shared trusted group `$REVIEW_GID`
   for CheckBox and InkBox. Use a different group `$RELAY_GID` for the
   InkBox-to-Sandbox sockets. InkBox must belong to that group.
3. Set `$CODEX_PACKAGE` to an unpacked Linux x86-64 Codex directory with
   `bin/codex`. Verify the archive against the [pinned digest](../../config/codex.lock.json)
   before unpacking. Set `$MODEL` and the trusted InkBox HTTPS Responses
   URL `$GATEWAY`. Store its credential in `$INK/model.token`.
4. Enable Socket Mode and subscribe to `message.im` on a test Slack app.
   Use `connections:write` for its app token. Enable bot scopes `im:history`,
   `im:read`, `users:read`, `users:read.email`, `chat:write`, `reactions:write`,
   `files:write` and `files:read`. Install the app and store tokens in
   `$INK/app.token` and `$INK/bot.token`. Set `$TEAM`, `$BOT` and `$OWNER`
   to the workspace ID, bot user ID and receipt owner's verified email.

## Inspecting the running service

InkBox imports its Maple package through `/opt/maple/maple`, a link to
`/opt/maple-source/maple` in the read-only deployment checkout. Startup
checks that both paths identify the same directory and verifies the paired
Sandbox image. The Sandbox gets its own runtime package without the checkout.

`inspect_maple` searches tracked Python files in that package on disk. The
build label identifies the original commit. If an administrator edits a
tracked file, the tool warns that loaded Python may differ. Rebuild and
redeploy the pair to make a change permanent.

## Start and verify

Launch each process in a separate service shell. Wait for its sockets before
starting the next one. Run the first two as CheckBox.

```sh
python3 -m scripts.run_checkbox_postgres_audit \
  --secret-file "$CHECK/audit_writer.uri" --state-directory "$CHECK/audit" \
  --inkbox-socket "$BUS/ink.sock" --checkbox-socket "$BUS/review-audit.sock" \
  --inkbox-uid "$INK_UID" --checkbox-uid "$CHECK_UID" --socket-gid "$REVIEW_GID" \
  --sandbox-uid 10000 --sandbox-gid 10000
```

```sh
python3 -m scripts.run_checkbox_service --state-directory "$CHECK/review" \
  --review-socket "$BUS/check.sock" --audit-socket "$BUS/review-audit.sock" \
  --inkbox-uid "$INK_UID" --audit-peer-uid "$CHECK_UID" \
  --audit-outbox-postgres-secret-file "$CHECK/review.uri" --development-allow-all
```

As the database administrator, connect to the new receipt database with
psql and run this query once.

```sql
SELECT queue_id FROM maple_slack_receipts.delivery_pause WHERE singleton;
```

Save that UUID alongside the Slack app configuration in InkBox. Set the
same value in the service environment before first start and every restart.
Do not look it up automatically on startup. A mismatch should stop startup
so the app cannot silently switch queues.

```sh
export MAPLE_SLACK_QUEUE_ID='<saved queue UUID>'
```

Run the Slack service as InkBox.

```sh
python3 -m scripts.run_shared_slack_service --namespace mapledev \
  --sandbox-image "$IMAGE" --workspace-volume mapledev-workspace \
  --app-token-file "$INK/app.token" --bot-token-file "$INK/bot.token" \
  --database-secret-file "$INK/inkbox.uri" --audit-socket "$BUS/ink.sock" \
  --checkbox-socket "$BUS/check.sock" --checkbox-uid "$CHECK_UID" \
  --team-id "$TEAM" --bot-id "$BOT" --receipt-owner "$OWNER" \
  --sandbox-root "$INK/runtime" --sandbox-uid 10000 --sandbox-gid 10000 \
  --socket-gid "$RELAY_GID" --worker-package "$CODEX_PACKAGE" --model "$MODEL" \
  --responses-endpoint "$GATEWAY" --model-token-file "$INK/model.token" \
  --thread-scoped-sessions --enable-session-notes
```

From a verified human account in that workspace, check a simple direct answer.
Then ask Maple to save a short shopping list and confirm the contents. Verify the
delegated result and file in the user's workspace. Wait for all work to finish.
Stop services gracefully in reverse order and repeat only the three start
commands with the same configuration, storage and database. In the same
Slack thread, ask for a change to the list. Verify the updated contents,
the original session binding and delivery to the correct thread. Record
the revision, host and redacted results. A successful build alone leaves
this live conversation and restart check outstanding.

## Optional Slack boards on a fixed URL

Skip this section for chat alone. For boards, use a dedicated HTTPS origin
you control. Any reverse proxy with WebSocket support works. Keep all
deployment values outside Git and use the operator's own account.

1. Install [Maple View](https://github.com/HaoxusTech/maple-plugin-view)
   using the [plugin guide](INDEPENDENT_PLUGINS.md). In a trusted checkout
   of View, run `npm ci` and `npm run build`. Mount the resulting `dist-pane`
   directory read-only in InkBox. Set `PANE` to its absolute path there.
2. As InkBox, create a private 32-byte key once, for example with
   `(umask 077; set -C; head -c 32 /dev/urandom > "$INK/view.key")`.
   Reuse this file across restarts. Never print it or mount it in the Sandbox.
3. Set the fixed origin in the Slack service environment. Replace the
   example with your own hostname. Include HTTPS and omit paths and queries.

   ```sh
   export MAPLE_VIEW_ORIGIN=https://boards.example.org
   ```

   Append these options to the shared Slack service command above.

   ```sh
   --view-port 18444 --view-assets "$PANE" --view-audit-key-file "$INK/view.key"
   ```

   An explicit `--view-origin` overrides the environment. Remove any
   `--view-preview-file` option. For a migration, repeat
   `--view-previous-origin` for each former origin whose cards you trust.
   New private preview links always use the configured current origin.
4. Forward only the View listener at `http://127.0.0.1:18444`. The same
   hostname serves the page, assets and WebSocket. Run the proxy in the
   network namespace that owns the listener.

   For a [Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/get-started/),
   use an existing active domain in your Cloudflare account. A named tunnel
   alone does not supply a public hostname. If the account has no domain,
   stop before changing the Slack settings. Do not use a rotating Quick Tunnel.

   Create a remotely managed tunnel. Add one published application route
   for the exact hostname in `MAPLE_VIEW_ORIGIN` to the listener above.
   Leave WebSockets enabled. Store the connector token in a protected file
   outside Git readable only by the connector's user. Set `TUNNEL_TOKEN_FILE`
   to its absolute path.

   **Host-run InkBox (the setup above).** Install the
   [cloudflared CLI](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/downloads/)
   on the same Linux host. Run this as the connector user in a separate
   terminal, or supervise the same command for unattended restarts.

   ```sh
   curl -fsS http://127.0.0.1:18444/view-assets/pane.css -o /dev/null
   cloudflared tunnel --no-autoupdate run --token-file "${TUNNEL_TOKEN_FILE:?}"
   ```

   **Containerized InkBox only.** Instead of the host command, set
   `NETWORK_OWNER` to the container owning InkBox's network namespace.
   Give the connector UID read access to the token file. Recreate the
   connector when replacing that network owner.

   ```sh
   docker run -d --name maple-view-tunnel --restart unless-stopped \
     --network "container:${NETWORK_OWNER:?}" --cap-drop ALL \
     --security-opt no-new-privileges \
     --mount "type=bind,src=${TUNNEL_TOKEN_FILE:?},dst=/run/tunnel-token,readonly" \
     cloudflare/cloudflared:latest tunnel --no-autoupdate run --token-file /run/tunnel-token
   ```

   Alternatively, an existing ngrok endpoint can serve the same listener
   with `ngrok http http://127.0.0.1:18444 --url "$MAPLE_VIEW_ORIGIN" --inspect=false`.
   The free ngrok browser warning can block Slack. Check that a fresh
   browser receives the viewer directly before switching over.
5. In your Slack app's preview settings, register the exact hostname.
   Verify `/view-assets/pane.css` serves CSS and the WebSocket upgrade
   passes through. Send a chart request in a real Slack DM. Open the card
   once, ask for a correction and verify the open board updates. Restart
   the service and open the original card again. Only retire the old proxy
   and its allowed domain after this succeeds. Keep access links and
   browser fragments out of logs and support reports.
