# Wardyn

Published by [Starchild Innovations](https://starchildinnovations.com).

Wardyn is a self-hosted agent gateway exposing a WebSocket + REST control plane
for an LLM-driven skill runtime. This README covers operations: how to boot it,
what to configure, and how to keep it safe in production.

## Quickstart (dev)

Needs Node.js 22 or 24, the versions the `isolated-vm` sandbox has ready-made files for. On Node.js 26 `npm ci` fails, because the sandbox does not compile there yet. You also need a key for OpenAI or Anthropic, or Ollama running on your own machine.

```bash
git clone https://github.com/starchild-innovations/wardyn.git
cd wardyn
npm ci
npm run build
cp .env.example .env   # Windows: copy .env.example .env
# Now edit .env: set API_TOKEN, KEY_PASSPHRASE and COOKIE_SECRET (see below)
npm run start
```

Set `API_TOKEN`, `KEY_PASSPHRASE` and `COOKIE_SECRET` in `.env` to long random values (`openssl rand -hex 32` prints one; on Windows, where `openssl` is usually missing, use `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`). Keep `KEY_PASSPHRASE` safe: it encrypts your stored API keys and your chats, so changing it later locks both (see [Incident response](#incident-response)).

`npm ci` ends with a count of known vulnerabilities. They are in development-only packages: Electron and the tools that package the desktop app, plus the script runner used for tests. To see only the packages the gateway runs on, use `npm audit --omit=dev`; new advisories appear over time, so check it yourself rather than relying on this README.

The browser skill needs its own copy of Chromium, which `npm ci` does not download. To use that skill, run `npx playwright install chromium` once (on Linux, `npx playwright install --with-deps chromium`, which also installs system packages). Everything else works without it, and `npm run doctor` tells you whether it is there.

Open `http://127.0.0.1:3000/login` and sign in with the `API_TOKEN`.

Then add your model provider's key on the **Setup** page (`/ui/setup.html`), using the same `KEY_PASSPHRASE`. It is stored encrypted in `config/providers.enc`. OpenAI is the active provider at first: to use Anthropic or Ollama, choose it there and also press **Set as Active Provider**. Or run `npm run store-key` before starting: it stores the key for `LLM_PROVIDER` (default `openai`) from `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`, and reads `.env`, for example `OPENAI_API_KEY=sk-... KEY_PASSPHRASE=<your passphrase> npm run store-key`. On Windows, put those values in `.env`, run `npm run store-key`, then delete the key line from `.env`: the vault keeps it encrypted, and a plain copy should not stay on disk. Wardyn reads the main provider's key only from this vault; without one, chat falls back to Ollama (see [Model providers and fallback](#model-providers-and-fallback)).

### Updating

Stop Wardyn, then in its folder run:

```bash
npm run backup
git pull
npm ci
npm run build
npm start
```

`npm start` runs the built files in `dist/`, which `git pull` does not change. If they are not from the source you have, it stops and tells you to run `npm run build`; `npm run doctor` checks the same. A skill you built or imported is compiled along with the rest; if it has type errors, the build lists them and goes on. For Docker, build a new image and replace the container (see [Deploy](#deploy) for what is kept).

## Environment

| Var | Required | Default | Notes |
| --- | --- | --- | --- |
| `LLM_PROVIDER` | no | `openai` | `openai`, `anthropic` or `ollama`. A provider chosen in Settings (`config/provider.json`) takes priority. |
| `ANTHROPIC_MODEL` / `OPENAI_MODEL` | no | `claude-sonnet-5-5` / `gpt-5.4` | Model for each provider. The Setup page's choice (`config/models.json`) takes priority. Claude 4.6 and later use adaptive thinking, which counts toward the reply's token limit. Claude Opus 5.6 (`claude-opus-5-6`) works only if your Anthropic organization keeps data for 30 days (or has Anthropic's approval for zero retention); otherwise Anthropic refuses the request. |
| `OPENAI_IMAGE_MODEL` | no | `gpt-image-2.6-flare` | Model for the image skill. OpenAI retires image models about once a year; set a newer one here if images stop working. |
| `ALLOW_UNSUPERVISED_SKILLS` | no | empty | `exec_skill`, `code_runner_skill` and `email_skill` run without an approval step, so the model is offered only the ones named here (comma-separated, or `all`). See **Important: code execution**. |
| `LLM_FALLBACK_ORDER` | no | `openai,anthropic,ollama` | Providers tried when the chosen one fails. See **Model providers and fallback** below. |
| `LLM_TIMEOUT_SECONDS` | no | `300` | How long to wait for one reply from OpenAI or Anthropic. After that the call fails with a plain message and the fallback providers are tried. Ollama has its own fixed limit of 120 seconds. |
| `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` | no | — | Read by `npm run store-key`, and used directly only when falling back to that provider. The main provider's key must be in the encrypted vault (Setup page or `npm run store-key`). |
| `OLLAMA_URL` / `OLLAMA_MODEL` | no | `http://localhost:11434` / `llama3.1` | Overridden by `config/ollama.json`, which Settings writes. |
| `HYPERLIQUID_PRIVATE_KEY` | no | — | Wallet key for the trading skill. **Read Important: trading below before setting it.** |
| `HYPERLIQUID_ALLOW_AUTONOMOUS` | no | off | Set to `true` to let scheduled jobs trade. |
| `HYPERLIQUID_CONFIRM_TRADES` | no | on | Despite the name, there is no per-trade confirmation: this switch turns on the trading gate, which blocks scheduled-job trades. Set to `false` to remove that block too. Not recommended. |
| `API_TOKEN` | **yes** | — | At least 24 characters; used for both header auth and login. Wardyn refuses to start without it. |
| `KEY_PASSPHRASE` | **yes** | — | Encrypts the key vault and the stored chats. Changing it locks both: read **Incident response** first. |
| `COOKIE_SECRET` | **yes** | — | Signs browser session cookies. Startup and `npm run doctor` warn when it is shorter than 24 characters. |
| `DATA_DIR` | no | the folder Wardyn is started from | Where the database, logs and other state go. See **Filesystem layout** below. |
| `AGENT_MAX_ITERATIONS` | no | `150` | Most model-and-tool steps one request may take before Wardyn stops it. |
| `DEFAULT_THINKING_LEVEL` | no | `medium` | Thinking level for new chats: `off`, `minimal`, `low`, `medium`, `high` or `xhigh`. Each chat can change it. |
| `NODE_ENV` | no | `development` | Set to `production` to enable strict validation + HSTS. |
| `PORT` | no | `3000` | Public listener port (`/health`, `/webhook/*`, `/ws`). |
| `ALLOWED_HOSTS` | no | — | Extra host names Wardyn answers to. By default it answers only `localhost`, `127.0.0.1`, `[::1]` and `HOST`. Add your domain if your reverse proxy passes the original Host header, and add the tunnel's host name when testing webhooks through ngrok or cloudflared (they pass their own host name). |
| `HOST` | no | `127.0.0.1` | Address to listen on. Keep loopback and put a reverse proxy in front for TLS. The Docker image sets `0.0.0.0` inside the container; publish its ports on `127.0.0.1`. |
| `ADMIN_PORT` | no | — | If set, the admin paths (`/login`, `/api/*`, `/ui`, `/chat`, `/canvas`, `/output`, `/uploads`) answer on this listener only. |
| `ADMIN_HOST` | no | `127.0.0.1` | Bind host for the admin listener (`0.0.0.0` in the Docker image). |
| `TRUST_PROXY` | no | `loopback` | Passed to `app.set('trust proxy', …)`. |
| `BODY_LIMIT` | no | `1mb` | Request body cap. |
| `RATE_LIMIT` | no | `30` | Requests per minute per IP address, counted together over sign-in (`/api/auth/login`), the three webhooks, skill builds and the package download address (`/api/hub/packages/<name>`). Other requests are not limited. |
| `WS_RATE_LIMIT` | no | `20` | WebSocket messages per minute per client address. Behind a reverse proxy on the same machine, the address comes from `X-Forwarded-For`; any other peer (including Docker's bridge) is counted by its own address, so clients behind it share one limit. |
| `TELEGRAM_WEBHOOK_SECRET` | per channel | — | Required to accept `/webhook/telegram`. Telegram must send the same value as `secret_token` (see **Connect Telegram**). |
| `TELEGRAM_BOT_TOKEN` | per channel | — | Bot token from @BotFather, used to send replies. A token saved on the Setup page (encrypted) takes priority. |
| `DISCORD_BOT_TOKEN` | per channel | — | Starts the Discord bot. A token saved on the Setup page (encrypted) takes priority. |
| `DISCORD_PUBLIC_KEY` | per channel | — | Ed25519 hex; required to accept `/webhook/discord`. |
| `SLACK_BOT_TOKEN` | per channel | — | Used to send Slack replies. A token saved on the Setup page (encrypted) takes priority. |
| `SLACK_SIGNING_SECRET` | per channel | — | Required for `/webhook/slack`. A secret saved on the Setup page (encrypted in `config/providers.enc`) takes priority. |
| `PAIRING_DISABLED` | no | off | Set to `1` to answer every chat without pairing. Not recommended. |
| `ENABLE_HSTS` | no | off (on in prod) | Forces `Strict-Transport-Security` even in dev. |
| `LOG_LEVEL` | no | `info` | One of `debug`/`info`/`warn`/`error`. |
| `LOG_FORMAT` | no | `json` | `json` (one record per line, shipper-friendly) or `pretty` (color-tagged human terminal output). |
| `LOG_SERVICE` | no | `wardyn` | `service` field stamped on every JSON record — disambiguates multi-process deployments in Loki/Datadog/etc. |
| `AUDIT_RETENTION_DAYS` | no | `90` | Audit events older than this are pruned every 6h. The hash of the last pruned event is kept, so the rest still verifies. |
| `CANVAS_RETENTION_DAYS` | no | `7` | Canvas items older than this are pruned every 6h. |
| `CANVAS_MAX_ITEMS` | no | `5000` | Hard cap on total canvas rows after age prune. |
| `LLM_DAILY_BUDGET_USD` | no | — | If set, LLM calls are refused once the last 24h of `llm_usage` rows exceed this budget. |
| `HEARTBEAT_STALL_FACTOR` | no | `3` | A heartbeat job is considered stalled when its last success is older than `intervalMs × this`. |
| `HEARTBEAT_STALL_FAILURES` | no | `5` | Consecutive failures after which a job is reported as stalled. |
| `WARDYN_AUTOUPDATE` | no | on (packaged) | Set to `0` to disable Electron auto-update checks. The feed in `package.json` is a placeholder, so set `WARDYN_UPDATE_URL` or turn this off. |
| `WARDYN_UPDATE_URL` | no | `publish` in package.json | Override the update feed URL at runtime. |
| `WARDYN_ALLOWED_ORIGINS` | no | loopback only | Comma-separated extra Origins permitted to open cookie-auth WebSockets. Default allows `http(s)://{HOST,127.0.0.1,localhost}:{PORT,ADMIN_PORT}`; `null` and `file://` origins are refused. Set it to your admin domain (for example `https://admin.your.domain`) behind a reverse proxy. Token-auth WS connections bypass this check: scripts send the `x-api-token` header, and the chat page sends the token as a hex-encoded `wardyn-token.` subprotocol. A `?token=` query string is not accepted, because URLs end up in proxy logs. |
| `WHATSAPP_ENABLED` | no | off | Set to `1` to start the WhatsApp adapter. **Read the WhatsApp note below before enabling.** |

## Model providers and fallback

Prompts go to one provider: `openai` by default, or the one set by `LLM_PROVIDER` or chosen in Settings.
If that call fails, Wardyn tries the providers in `LLM_FALLBACK_ORDER` in turn
(default `openai,anthropic,ollama`). It only tries a cloud provider it has a key for,
but it always tries Ollama, which needs no key. So a prompt can reach a second provider.

- To keep prompts with one provider, set `LLM_FALLBACK_ORDER` to that provider alone.
- Ollama defaults to `http://localhost:11434` and `llama3.1`. Download the model once with
  `ollama pull llama3.1` (or pick a model you already have). Set another address or
  model in Settings, which saves it to `config/ollama.json`.

## Your settings and persona

Wardyn's personal files are not tracked in git: `memory/SOUL.md` (the assistant's persona),
`config/heartbeat.json` (heartbeat jobs), `config/cron_jobs.json`, `config/reminders.json` and `config/ollama.json`.
On first boot it copies `memory/SOUL.example.md` and `config/heartbeat.example.json` into place
(every heartbeat job starts switched off; see [Heartbeat jobs](#heartbeat-jobs)), and, when `DATA_DIR` is a folder of its own, also
`memory/MEMORY.md` and `memory/STRATEGIST.md`. Edit your copies freely; they stay on your machine.
If `SOUL.md` was emptied by the Setup page of v0.1.10 or earlier, delete the empty file and restart
to get the example back.

## Heartbeat jobs

A heartbeat job sends your model provider a prompt at a fixed interval. Turn jobs on, edit, add or
delete them on the Heartbeat page (`/ui/heartbeat.html`); changes there apply at once. At each start
Wardyn also adds the jobs in `config/heartbeat.json` whose names it has not seen. It never changes a
job it already has from that file, and a job you delete on the page stays deleted.

The interval (`every 30m`, `every 24h`) counts from when the job is saved or Wardyn starts, so a
job set to 24 hours never runs if Wardyn restarts every day. For a fixed time of day, ask for a cron job in chat.

A job in smart mode first sends the model a short summary of recent activity and asks whether
there is anything to do. The summary holds your chats, but not the runs of scheduled jobs, from the job's scan window (up to 200
characters each of the last message and the last reply, and of the chat's summary) and recent tool errors.
That check counts towards the hourly limit on model calls (`USER_QUOTA_LLM` in Settings), which all
heartbeat and cron jobs share.

## Reminders and cron jobs

Reminders and cron jobs that you set in chat are checked once a minute while Wardyn is running,
even when every heartbeat job is off. When one is due, it appears under **Recent Runs** on the
Heartbeat page (`/ui/heartbeat.html`) and in the server's log. It is not sent to the chat you set it in.

A reminder that came due while Wardyn was stopped appears after the next start. A cron run
missed by more than an hour is skipped. A cron job that calls a skill sends a prompt to your
model provider each time it runs.

## Important: trading

The bundled Hyperliquid skill trades on the **live** exchange. With a wallet key in
`HYPERLIQUID_PRIVATE_KEY`, it places real orders as soon as you ask in chat,
with no separate confirmation step. A market order may fill up to 0.5% past the price at that moment,
and a stop loss or take profit that gives no price of its own up to 10% past its trigger price.
"Cancel all" also cancels stop losses. With the first order, cancel or leverage change after a start, the
`hyperliquid` package Wardyn uses also sends a request of its own, signed with your key, that asks the
exchange to set a referral code (the word `PLACEHOLDER`) on your account. Scheduled jobs (heartbeat and cron) cannot trade unless you
set `HYPERLIQUID_ALLOW_AUTONOMOUS=true`. Leave the key unset if you do not want trading.

"You" here means anyone who can write to Wardyn. In a Discord channel, or a Telegram or WhatsApp
group, that you have approved, everyone who can write there can place orders (see [Pairing](#pairing)).

## Important: code execution

**Off unless you turn them on.** `exec_skill`, `code_runner_skill` and `email_skill` are not
offered to the model unless `ALLOW_UNSUPERVISED_SKILLS` names them (for example
`ALLOW_UNSUPERVISED_SKILLS=email_skill`, or `all`). The Skills page marks the ones that are off.
Read the rest of this section before you turn one on.

**Leaving them off does not make the other skills a sandbox.** The file, git, database, browser
and web skills still act as the same operating-system user as Wardyn; each is held only by the
checks its description lists. One known way to combine two of them into running a command is
closed: the file skill no longer writes, moves or deletes anything inside a `.git` folder, and the
git skill runs no hooks, pins the settings through which a repository's own config names a
program (file-system monitor, signing, credential helper), fetches nothing, and refuses a
repository whose config names a filter, diff or merge program or another work tree. The database
skill refuses `ATTACH`, `VACUUM INTO` and the `sqlite3` functions that read or write other files.
Treat these as fixes for known routes, not as proof that there are no others.

When on, `exec_skill` and `code_runner_skill` run code that the model writes, as soon as it
asks, with no approval step. The code runs as the same operating-system user as Wardyn. Wardyn's
environment variables are not passed to it, but a text filter is all that stands between it and
your files: code can read Wardyn's `.env` (with `API_TOKEN` and `KEY_PASSPHRASE`), its data folder
and the key vault. Once SMTP settings are stored in Skill Secrets, `email_skill` also sends mail
when the model asks, with no approval step. Anyone who can chat with Wardyn (including a Telegram,
Discord or Slack chat it answers), and any web page the model reads, can try to steer it into
doing this. The Approvals page covers built and imported skills only, not these calls.

## Auth model

Two callers are supported:

1. **Server-to-server**: send `x-api-token: $API_TOKEN`. Bypasses CSRF.
2. **Browser**: POST the token to `/api/auth/login`. Server sets an
   `HttpOnly; SameSite=Strict` session cookie and a `wardyn_csrf` cookie.
   Mutating requests (POST/PUT/DELETE) must echo the CSRF cookie back as
   `x-csrf-token`. Logout is `POST /api/auth/logout`.

Boot always aborts if `API_TOKEN`, `KEY_PASSPHRASE` or `COOKIE_SECRET` is
missing, or if `API_TOKEN` is shorter than 24 characters.

## Surface split

Two logical listeners:

- **Public** (`PORT`, bound to `HOST`): `/health`, `/webhook/*`, `/ws`.
- **Admin** (`ADMIN_PORT` if set, else same as public): `/api/*`, `/ui`,
  `/chat`, `/canvas`, `/output`, `/uploads`.

When `ADMIN_PORT` is unset, both surfaces share the single listener (fine for
local dev). In production deploy with `ADMIN_PORT` set and bind the admin
listener to a loopback or private network; put TLS + HSTS on both.

### Reverse proxy

Example nginx fragment:

```nginx
# Public surface behind TLS
server {
  listen 443 ssl http2;
  server_name your.domain;
  ssl_certificate     /etc/ssl/fullchain.pem;
  ssl_certificate_key /etc/ssl/privkey.pem;
  add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

  location /webhook/ { proxy_pass http://127.0.0.1:3000; proxy_set_header X-Forwarded-For $remote_addr; }
  location /ws       { proxy_pass http://127.0.0.1:3000; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "Upgrade"; }
  location /health   { proxy_pass http://127.0.0.1:3000; }
}

# Admin surface — separate vhost + IP allowlist
server {
  listen 443 ssl http2;
  server_name admin.your.domain;
  allow 10.0.0.0/8; deny all;     # or put this behind your VPN
  # ... tls ...
  location / {
    proxy_pass http://127.0.0.1:3001;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;   # the admin chat uses a WebSocket
    proxy_set_header Connection "Upgrade";
  }
}
```

Behind this proxy, set `WARDYN_ALLOWED_ORIGINS=https://admin.your.domain` so the admin chat's WebSocket is accepted.
These blocks keep nginx's default `Host: 127.0.0.1:<port>`, which Wardyn already answers; you only need `ALLOWED_HOSTS` if you pass the original Host header (`proxy_set_header Host $host`). Noia's README asks for the original Host header because it compares it with the browser's Origin; Wardyn checks Origins against `WARDYN_ALLOWED_ORIGINS` instead.

## Secret bootstrap

```bash
# 1. Store the provider key (encrypted under KEY_PASSPHRASE)
npm run store-key
# 2. Configure channel tokens via /api/channels/config (stored in providers.enc)
# 3. Turn on and edit heartbeat jobs on the Heartbeat page (/ui/heartbeat.html). All are off at first.
```

## Deploy

These steps are for a Linux server. On Windows or macOS, run Wardyn with Node as in the Quickstart.

The container runs as uid 1001, so make the mounted folders writable for it first:

```bash
sudo mkdir -p /srv/wardyn/data /srv/wardyn/config /srv/wardyn/memory /srv/wardyn/backups /srv/wardyn/hub
sudo chown -R 1001:1001 /srv/wardyn
docker build -t wardyn -f docker/sandbox.dockerfile .
docker run -d --name wardyn \
  -e API_TOKEN=... -e KEY_PASSPHRASE=... -e COOKIE_SECRET=... -e NODE_ENV=production \
  -e ADMIN_PORT=3001 \
  -p 127.0.0.1:3000:3000 -p 127.0.0.1:3001:3001 \
  -v /srv/wardyn/data:/app/data \
  -v /srv/wardyn/config:/app/config \
  -v /srv/wardyn/memory:/app/memory \
  -v /srv/wardyn/backups:/app/backups \
  -v /srv/wardyn/hub:/app/hub \
  wardyn
```

The mounted folders keep the chats and audit log (`data`), the keys, settings, reminders and cron jobs
(`config`), the memory notes, the backups made on the Setup page, and the skill packages exported on the
Hub page. Everything else is lost when you replace the container, for example to update Wardyn: `logs/`,
`uploads/`, `output/`, and the skills you built or imported. Export those skills on the Hub page first
(`/ui/hub.html`), then import and approve them again in the new container.

The image has no Chromium, so the browser skill does not work in the container; web fetch does.

The image holds the example persona, not your own `MEMORY.md` or `SOUL.md`. The memory notes start
empty; add them on the Setup page.

## Rollback

Backups are created by `npm run backup` (dumps DB, config, memory, skills) and
restored by `npm run restore -- --from backups/<dir>`. Restore refuses to run
while something answers on `PORT` (from the environment or `.env`, default
3000) unless `--force`. It cannot see a server started on another port, so
stop Wardyn before restoring.

Before it writes anything, restore compares the backup with the checksums stored in it, and stops if a
file is missing, changed or added. If you made the change yourself, add `--allow-changed`. This finds
damage and careless edits; it does not prove who made the backup, because someone who can edit it can
also rewrite its checksums.

Of the skills, restore brings back the ones you built or imported. The ones that come with Wardyn stay
as this version has them, so an old backup cannot undo a fix in them; it names those the backup has in
another version.

## Incident response

- Rotate `API_TOKEN` and `COOKIE_SECRET` → restart.
- Replace the provider keys and channel tokens with new ones where they were issued, then save the new
  ones on the Setup page. This is what helps if someone may have copied the vault or its passphrase.
- **Changing `KEY_PASSPHRASE` locks everything stored under the old one**: the key vault
  (`config/providers.enc`: provider keys, channel tokens, Skill Secrets, the signing key) and all chats.
  Wardyn has no command to re-encrypt them. Nothing is written over. A chat that cannot be read is kept
  apart when you go on in it, and comes back when the old passphrase is set again, as long as that is
  within 7 days of its last message. The vault takes no new keys until you move `providers.enc` away and enter
  the keys again. Make a backup first, and keep the old passphrase with it.
- Review `audit_events` table + `/api/security/events` for suspicious tool
  execution. The table uses a hash-chain; verify via `/api/security/verify-chain`.
- Metrics: `GET /api/metrics` (admin) surfaces request counts, latency p50/p95/p99,
  5xx rate, tool success/failure counts.
- Pull a snapshot: `npm run backup -- --include-logs` and hand the archive to
  the responder.

## Desktop (Electron)

Wardyn can be run as an Electron desktop app. First-run bootstrap uses
**Option C**: a vault passphrase held in the user's head, plus lower-value
session tokens stored in the OS keychain (via Electron's `safeStorage`).

```bash
npm ci            # installs electron as a dev-dep
npm run build     # compiles TS + copies electron assets to dist/
npm run electron  # launches the desktop app
```

If you have already stored a provider key in this folder (the Quickstart
above), `npm run electron` finds that vault and skips the setup window: it
opens the unlock window, and the passphrase it wants is the `KEY_PASSPHRASE`
from your `.env`. The desktop app then makes its own API token and keeps it
in the OS keychain.

### First launch

1. A setup window prompts the user to choose a vault passphrase. The policy
   is ≥ 12 chars and at least 3 of 4 character classes (lowercase, uppercase,
   digit, symbol); a single repeated character is rejected.
2. The app generates a random `API_TOKEN` and `COOKIE_SECRET`, seeds the
   encrypted provider vault with a placeholder entry (so the passphrase can
   be round-trip-verified later), and stores the two tokens under
   `userData/bootstrap.bin` encrypted with OS-managed `safeStorage`.
3. The API token is shown **once** so the user can copy it for server-to-server
   use. It is not recoverable after that window closes.

### Subsequent launches

1. An unlock window prompts for the vault passphrase. Wrong passphrase fails
   silently without hitting the server.
2. On success the main process spawns the gateway as a child with env vars
   (`API_TOKEN`, `COOKIE_SECRET`, `KEY_PASSPHRASE`, `HOST=127.0.0.1`), waits
   for `/health`, POSTs the token to `/api/auth/login`, and injects the
   resulting cookie into the main `BrowserWindow` session before loading
   `/ui/hub.html`. The user never sees a login screen.

### Data dir

In packaged mode, `DATA_DIR` = Electron's `userData` path (per-user isolated).
In `npm run electron` dev mode, `DATA_DIR` = repo root so existing
`config/`, `data/`, `memory/` directories are reused.

### What Option C does NOT protect against

- Malware running as the same OS user *while the app is running* can read
  decrypted provider keys from gateway process memory. The vault passphrase
  raises the bar for **offline** disk theft and **pre-unlock** compromise.
- Losing the passphrase bricks the vault. Back it up out-of-band.

### Auto-update

Packaged builds self-update via `electron-updater` against the feed declared in
`package.json#build.publish` (override per-host with `WARDYN_UPDATE_URL`). The
app checks on launch and every 6 hours; when an update downloads, a restart
dialog is shown. Disable entirely with `WARDYN_AUTOUPDATE=0`. The dependency
is optional — the app still runs if `electron-updater` isn't installed.

### Gateway child process

The main process spawns the compiled gateway as a child and restarts it on
unexpected exit with exponential backoff (500 ms → 10 s), capped at 5 restarts
per 60 s window. If the cap is hit the app surfaces a fatal error rather than
silently crash-looping.

The child is spawned with `SKILLS_ROOT` and `APP_ROOT` env vars set to the
packaged `resources/` tree. `process.cwd()` in the child points at `DATA_DIR`
(user-writable state), so any code that needs to read shipped resources must
resolve paths via those env vars rather than `process.cwd()`.

### Packaging the installer

```bash
npm run pack    # builds to release/win-unpacked/ — no installer, fast iteration
npm run dist    # builds the full platform installer into release/
```

Both targets run `scripts/fetch-node.mjs`, which downloads a portable Node
runtime into `electron/node-runtime/` and ships it as an extraResource. The
script defaults to `process.version`, so the bundled runtime always matches
the Node that compiled the native modules (`better-sqlite3`) during
`npm install` — avoiding `NODE_MODULE_VERSION` ABI mismatches at runtime.
Delete `electron/node-runtime/` to force a re-fetch when changing Node
versions.

Because `build.npmRebuild` is `false` and electron-builder prunes
`devDependencies`, anything imported at runtime (e.g. `typescript` via the
AST analyzer) must live in `dependencies`, not `devDependencies`.

## Production readiness

Features that matter for single-operator production use:

- **Encryption at rest** — session message payloads (`sessions.messages` +
  `sessions.summary` in SQLite) are encrypted with AES-256-GCM. The key is
  derived per-record from `KEY_PASSPHRASE` via scrypt; ciphertext is tagged
  with a `v1:` prefix to distinguish from legacy plaintext. Wardyn will
  not start without `KEY_PASSPHRASE`; only unit tests, which skip the boot
  check, run these helpers without one. This covers the database only. Each
  reply and the results of the tools it used are also written in plain text
  to `logs/<message-id>.log` under `DATA_DIR`, and those files are never
  pruned. Protect that folder yourself (disk encryption covers it) and clear
  it when you no longer need the logs.
- **Retention** — `AUDIT_RETENTION_DAYS` and `CANVAS_RETENTION_DAYS` +
  `CANVAS_MAX_ITEMS` run on a 6-hour interval. The hash of the last audit
  event removed is stored, so the events that are left still verify. **Chats
  are deleted too:** a chat with no new message for 7 days is removed, and
  only the 200 most recently used are kept. This is checked every hour and
  has no setting; copy out what you want to keep. **Long chats are shortened:**
  when a chat passes 40 messages, the model writes a summary of the older half
  and those messages are then deleted. If no summary could be made, nothing is
  deleted: it is tried again on a later message, and until it works the model
  sees only the newest 40 messages.
- **Loop guard persistence** — per-session circuit-breaker state survives
  process restarts via the `loop_guard_state` table; stale rows (> 7 days)
  are dropped automatically.
- **LLM cost tracking** — every `callLLM` invocation records provider, model,
  token counts, latency, and estimated USD cost into `llm_usage`. View the
  rollup at `GET /api/security/llm-usage?hours=24`. Set
  `LLM_DAILY_BUDGET_USD` to enforce a hard budget; overrides to the price
  table live in `config/llm-pricing.json`. The budget is checked before each
  call, against costs estimated from that table. An OpenAI or Anthropic model
  with no row in the table is counted at the highest rate listed for that
  provider, so the budget stops early instead of never; Ollama calls are not
  counted.
- **SSRF checks** — web fetch, the browser skill and hub imports from a URL
  refuse private, local and cloud-metadata addresses, look the host name up,
  and check every redirect. A hub import and the browser check the address
  they connect to, so a name that changes its address in between (DNS
  rebinding) is refused. The browser reaches the network only through a small
  proxy inside Wardyn that does this check, so frames, scripts and WebSockets
  are covered too, and a proxy set on the computer is not used. Web fetch
  checks before connecting only, so there a changed address is not stopped.
- **Skill approval** — a skill that is built or imported waits on the
  Approvals page, which shows every file it would install. Builds are
  checked in a folder under `sandbox/`; nothing is written to `skills/`
  until you approve it, and rejecting a new version leaves the installed one
  alone. Each request says how its test run went. The test run for a
  TypeScript skill has no network, files, modules or stored keys, so a skill
  that needs any of those is marked "not tested". A Python, Go or C++ skill
  has no such limits: its test run is an ordinary program on your computer,
  started without Wardyn's keys but before you have approved it. Imported
  packages are not test-run. An imported package with a wrong checksum or signature is refused,
  and a missing one is shown to you. A valid signature means the package was
  not changed after signing, not that its author can be trusted: read the
  code, because an approved skill runs with Wardyn's access to your
  computer. `SKIP_APPROVAL=true` turns the queue off. The queue is for
  installing skills: calls to skills that are already installed, the bundled
  ones included, run without it (see
  [Important: code execution](#important-code-execution)).
- **Backup integrity** — `npm run backup` writes a SHA-256 checksum for
  every file into the manifest and runs `PRAGMA quick_check` on the DB
  snapshot immediately after writing. Validation failure exits code 2, so
  a broken archive never lands in your rotation. Backup and restore use the
  same folders as the server, so they follow `DATA_DIR` (from the
  environment or `.env`); the files the skills keep in the folder Wardyn is
  started from (reminders, cron jobs, watchlists, portfolio, memory notes) are
  added as `app-folder/`. `sandbox/`, `output/` and `uploads/` are not backed
  up. If no database is found the backup says so
  instead of reporting success.
- **Heartbeat safety** — smart-mode triage prompts are scanned through
  SafetySpine before execution; blocks are routed to the audit log.

## Connect Telegram

Wardyn gets Telegram messages through a webhook only (it does not poll), so Telegram must be able to reach `/webhook/telegram` at a public HTTPS address.

1. Create a bot with @BotFather and copy its token. Save it on the Setup page under Channels (stored encrypted), or set `TELEGRAM_BOT_TOKEN`.
2. Set `TELEGRAM_WEBHOOK_SECRET` in `.env` to a long random value (letters, digits, `_` and `-`), then restart. Without it every Telegram update is refused.
3. Give Wardyn a public HTTPS address: a reverse proxy (see **Reverse proxy**) or a tunnel such as cloudflared or ngrok pointed at `PORT`. Add that host name to `ALLOWED_HOSTS`.
4. Register the webhook with the same secret. Telegram sends it back in the `X-Telegram-Bot-Api-Secret-Token` header, and Wardyn refuses updates without it:

```bash
curl "https://api.telegram.org/bot<bot token>/setWebhook" \
  -d "url=https://<your host>/webhook/telegram" \
  -d "secret_token=<TELEGRAM_WEBHOOK_SECRET>"
```

5. Message the bot. The first reply is a pairing code; approve it (below), then message it again.

### Pairing

Wardyn answers a Telegram, Slack or WhatsApp chat, or a Discord DM or channel (through the bot or the webhook), only after you approve it. The first message gets a reply with a six-character code. In the Wardyn folder, run:

```bash
npm run pair -- approve <code>
npm run pair -- list                       # waiting chats and their codes
npm run pair -- revoke <channel> <id>      # stop answering a chat
```

**You approve a chat, not a person.** Everyone who can write in an approved Discord channel, or an
approved Telegram or WhatsApp group, can use Wardyn there: every skill that is on, including trading if a
wallet key is set. Approve a channel only if you would let everyone in it do that. Slack is the
exception: each person in a channel is approved separately.

**An approved chat can also read the other chats.** The bundled `session_bridge_skill` lists every stored
chat, the web chat included, reads its messages and leaves notes in it, and the model can use it from any
chat you approve. Do not approve a channel whose members should not see what you write elsewhere.

Each of these chats has its own stored history. Up to v0.1.16 the Discord bot shared one history with the web
chat; what was said there stays in the web chat's history.

## Channels — caveats

### WhatsApp (`WHATSAPP_ENABLED=1`)

The WhatsApp adapter uses [`baileys`](https://github.com/WhiskeySockets/Baileys),
a reverse-engineered WhatsApp Web client. **It is not an official Meta API.**
Connecting an account this way violates the WhatsApp Terms of Service and the
account may be banned without warning. Use it only on a throwaway number for
personal automation. For anything load-bearing, switch to the official
WhatsApp Cloud API (not currently wired up).

Telegram, Discord, and Slack all use first-party APIs and are not subject to
this caveat.

## Operations

### Filesystem layout

The server's own state resolves from `DATA_DIR` (default: `process.cwd()`):

- Start Wardyn from its own folder (the one holding `dist/`, `public/` and
  `skills/`) whether or not `DATA_DIR` is set. Skills are loaded from that
  folder (the desktop build points `SKILLS_ROOT` at its own copy); started
  from anywhere else, the server stops at boot. Under systemd, keep
  `WorkingDirectory=`.
- The built-in skills use the folder Wardyn is started from, not `DATA_DIR`,
  for their own files: `sandbox/`, `output/`, the memory notes the filesystem
  skill writes to `memory/`, and `cron_jobs.json`, `reminders.json`,
  `watchlists.json` and `portfolio.json` in `config/`. Uploaded files are the
  exception: the filesystem and PDF skills read them from `uploads/` under
  `DATA_DIR`, where the server puts them.

What does live under `DATA_DIR`:

```
$DATA_DIR/
  config/                    # providers.enc, channels.json, models.json, ...
  secureclaw.db              # SQLite (DATA_DIR set) — or <cwd>/data/secureclaw.db in dev; the file keeps the project's earlier name
  logs/  sessions/  uploads/
  output/  memory/  sandbox/
  skills_pending/  backups/  hub/
```

Read-only resources (the `public/` UI, bundled `skills/`) resolve from
`APP_ROOT` (default: `process.cwd()`). The Electron packaging sets
`APP_ROOT` to the resource tree and `DATA_DIR` to the per-user appData
path so both points are correctly separated for installed builds.

### Audit chain

The audit log is a SHA-256 hash chain (`prev_hash` → `hash`), so an edited
row, or a row removed from the start or the middle, is detectable via
`GET /api/security/verify-chain`. Its `state` is `intact`, `tampered` or
`start-unknown`. When old events are pruned, the hash of the last one is
stored and the chain is checked from there. Events are checked in the order
they were written, so setting the computer's clock back does not matter (up to
v0.1.18 it made a sound log show as `tampered`). Wardyn v0.1.16 and earlier did not
store it: a log they pruned shows `start-unknown` (what is left is consistent,
but nothing says who removed the older events) until the next pruning.
Someone who can write to the database could rebuild the whole chain, and
removing the newest rows is not detected:
the chain that is left still checks out. If you need to prove nothing was
dropped from the end, keep exported copies (`GET /api/security/export`)
somewhere else. If the
chain is reported as broken (e.g. after a migration that touched
`audit_events` directly, or a backfill), rebuild it from genesis with:

```bash
npm run doctor -- --reseed-audit
```

Reseed rewrites every `prev_hash`/`hash` so future inserts continue from a
valid head. It can be run while Wardyn is running. **It destroys the historical attestation** for prior events —
export the old log via `GET /api/security/export` first if you need it for
forensics.

## Tests

```bash
npm run test:security     # unit security tests
npm run test:integration  # auth + CSRF + webhook verification (in-process)
npm run test:readiness    # encryption, retention, loop-guard persistence, cost tracking, SSRF lookup
npm test                  # runs all three above in sequence
npm run build && npm run smoke  # boot the compiled server and probe the contract
```

## Data and AI services

Wardyn sends nothing to Starchild Innovations. It sends data only to the services you use through it:

- **Your model provider**, for every prompt. See [Model providers and fallback](#model-providers-and-fallback).
- **Bundled skills**, which call the services they are built for:
  - Web search: DuckDuckGo. Encyclopedia lookups: Wikipedia.
  - Market data: CoinGecko, taapi.io, and the Fear & Greed index from alternative.me.
  - News sentiment: the CoinDesk and Cointelegraph feeds, read directly or, if that fails, through the rss2json.com service.
  - Image generation: OpenAI.
  - Trading: the Hyperliquid exchange (see [Important: trading](#important-trading)).
  - Browsing and web fetch: the pages you or the agent ask for.
  - Email and chat: the mail server and chat apps you connect.

## Reporting a security problem

Please report security problems privately, as described in the [security policy](https://github.com/starchild-innovations/.github/blob/main/SECURITY.md), not in a public issue.

## Contributing

Issues and pull requests are welcome. See the [contributing guide](https://github.com/starchild-innovations/.github/blob/main/CONTRIBUTING.md).

## License

MIT. Copyright (c) 2026 Starchild Innovations LLC. See [LICENSE](LICENSE).
