# Slack Sheets

Create a Google Sheet in a configured Drive folder. Run `/new-sheet` to open a form,
paste a puzzle URL such as `https://puzzles.mit.edu/2026/hunt/puzzles/lights_down_mode/`,
and the sheet is named after the last path segment (`lights_down_mode`). Passing the URL, as in
`/new-sheet https://puzzles.mit.edu/2026/hunt/puzzles/lights_down_mode/`, opens the form prefilled so you
can create the sheet or cancel. The form previews the sheet name as you edit the puzzle URL.
`/new-sheet Sheet Name` still creates a sheet with exactly that name.
The app receives Slack commands over Socket Mode, an outbound WebSocket connection
that it opens to Slack, so Slack never needs to reach it over HTTP. Bolt for JavaScript
handles the connection, command acknowledgements, and replies. Google authorization is
per user, with tokens stored locally in DuckDB. The only inbound HTTP endpoint is
`/oauth2callback`, which Google redirects the user's browser to.

## Configuration

Use Node.js 22 or later. Run `npm install`, then configure these values in `.env`:

- `SLACK_BOT_TOKEN`: Bot User OAuth Token from Slack's OAuth & Permissions page.
  Bolt uses it to verify the app's identity at startup.
- `SLACK_APP_TOKEN`: an app-level token (it starts with `xapp-`) with the
  `connections:write` scope. Create it under Basic Information → App-Level Tokens.
  This is what authenticates the Socket Mode connection, so keep it secret.
- `TOKEN_ENCRYPTION_KEY`: base64-encoded 32-byte key used to encrypt stored Google
  refresh tokens. Generate one with `openssl rand -base64 32`. Keep it out of Git
  and back it up: if it is lost, users simply authorize Google again.
- `PUBLIC_URL`: the public `https://` origin Google redirects the browser to after
  authorization, for example `https://NAME.sipb.cloud`. Set this when deploying. When
  it is unset, the app starts an ngrok tunnel for local development instead. For
  local development you can also set `PUBLIC_URL=http://localhost:3000` and skip ngrok,
  since Google accepts `http://localhost` redirect URIs for testing; the browser that
  completes authorization must then be on the same machine.
- `NGROK_AUTHTOKEN`: ngrok account authtoken, needed only for local development
  (when `PUBLIC_URL` is unset).
- `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`: Google OAuth web client credentials.
- `GOOGLE_FOLDER_ID`: destination Drive folder ID.
- `GOOGLE_SERVICE_ACCOUNT_KEY`: the service account's JSON key, either as raw JSON or
  base64-encoded (`base64 -w0 key.json`), which avoids quoting and escaping problems.
- `ADD_URL_TO_SHEET`: optional. Set to `true` to write the pasted puzzle URL into cell A1
  of the new sheet. This uses the Google Sheets API, so enable it in the Google Cloud
  project. Sheets created with `/new-sheet Sheet Name` have no URL to add.
- `PORT`: optional local port, defaulting to `3000`.

Enable the Google Drive API and configure the Google OAuth consent screen for
the `https://www.googleapis.com/auth/drive.file` scope. Under this scope, users
can only see files they created, so they can't detect sheets made by others.
The app therefore checks for duplicate names as a service account:

1. Create a service account in the same Google Cloud project and download a JSON key.
2. Share the destination folder with the service account's email as **Viewer**
   (or add it as a member of the Shared Drive). New sheets in the folder
   inherit that access.
3. Set the key's contents as `GOOGLE_SERVICE_ACCOUNT_KEY`. The app requests the
   `drive.metadata.readonly` scope for the service account; no consent screen
   or verification is involved. Treat the key as a secret.

The destination folder must also be writable by every user who runs the command.

In the Slack app's settings:

1. Under **Socket Mode**, turn on **Enable Socket Mode**.
2. Under **Basic Information → App-Level Tokens**, generate a token with the
   `connections:write` scope and use it as `SLACK_APP_TOKEN`.
3. Under **Slash Commands**, define `/new-sheet`. With Socket Mode on, no Request URL
   is needed, and any existing one is ignored.
4. Under **Interactivity & Shortcuts**, turn on **Interactivity** so the form can be
   submitted. With Socket Mode on, no Request URL is needed.
5. Keep the `commands` scope and install the app in your workspace. Replies use
   `response_url` (the form carries it along), so this flow does not need `chat:write`.

Run `npm start`. When Slack's connection is up it prints
`Connected to Slack with Socket Mode`, plus the **Google OAuth redirect URI**. Register
that exact URI on the Google web client. The client can have several redirect URIs, so
local and deployed ones can coexist.

With `PUBLIC_URL` unset and no working ngrok tunnel, the app exits with an error
rather than running with broken authorization links. No separate `ngrok http`
process or `BASE_URL` setting is needed.

On first use, follow the Google authorization link, then rerun `/new-sheet`.
Expired or revoked Google authorization prompts you to authorize again.

## Deployment

The [Dockerfile](Dockerfile) builds a Node 22 image that runs as a non-root user from
`/data`, so `tokens.duckdb` is stored there. Mount a persistent volume at `/data`, and
run a single instance because DuckDB allows one writer. Secrets are never baked into the
image; provide them as environment variables.

On [Hyades](https://hyades.mit.edu/inessential.html), the image is published to
`ghcr.io/adamshire123/slack-sheets` (see Continuous deployment below). Configure the
microVM roughly like this (secret values elided):

```json
{
    "slack-sheets": {
        "image": "ghcr.io/adamshire123/slack-sheets",
        "ports": { "NAME": 3000 },
        "volumes": { "slack-sheets-data": "/data" },
        "envs": {
            "PUBLIC_URL": "https://NAME.sipb.cloud",
            "SLACK_BOT_TOKEN": "...",
            "SLACK_APP_TOKEN": "...",
            "TOKEN_ENCRYPTION_KEY": "...",
            "GOOGLE_CLIENT_ID": "...",
            "GOOGLE_CLIENT_SECRET": "...",
            "GOOGLE_FOLDER_ID": "...",
            "GOOGLE_SERVICE_ACCOUNT_KEY": "..."
        },
        "network": "",
        "expose": ["NAME"],
        "exposeports": []
    }
}
```

`"network": ""` allows the outbound connections to Slack and Google that Hyades blocks by
default, including the Socket Mode WebSocket. `expose` makes the site reachable without MIT
login so a browser returning from Google's consent screen can reach `/oauth2callback`.
Then register `https://NAME.sipb.cloud/oauth2callback` as a Google redirect URI. Environment
values in the Hyades config are stored in plain text, so limit who can access that account.

The app uses Socket Mode because Hyades' proxy deliberately drops requests whose user agent
contains `Slackbot`, which is what Slack's HTTP webhooks send, so Slack cannot call an app
hosted there over HTTP. Socket Mode makes only outbound connections, which are not affected.

### Continuous deployment

[.github/workflows/deploy.yml](.github/workflows/deploy.yml) runs the tests on every pull
request and push to `main`. On `main` it then builds the image, pushes it to
`ghcr.io/OWNER/REPO` as `latest` and `sha-<commit>` (use the latter to roll back), and
asks Hyades to update. It uses GitHub's built-in token for the registry, so no registry
credential is stored.

- **First run:** start it from the repo's Actions tab (it supports manual runs, which
  only publish when run on `main`). New ghcr.io packages can be private by default; open
  the package's settings on GitHub and make it public so Hyades can pull it without
  credentials. The image contains no secrets.
- **Hyades update (optional):** add a repository secret named `UPDATE_TOKEN` (Settings →
  Secrets and variables → Actions) with the token printed by `updtoken` in the Hyades
  console. Without it, Hyades still picks up new images in its daily update.

Anything pushed to `main` that passes the tests is deployed, so protect that branch.

### Troubleshooting

On startup, `Connected to Slack with Socket Mode` means both Slack tokens were accepted. Each
Slack command that arrives is logged by name only (`{"slackCommand":"/new-sheet"}`), never its
text. Each HTTP request, which in practice is Google's redirect, is logged as one JSON line with
its method, path, and status. Query strings, headers, and bodies are never logged, since they
can hold OAuth codes. On Hyades, read the logs with `logs NAME`.

- `Failed to start Slack app: ... invalid_auth`: `SLACK_BOT_TOKEN` or `SLACK_APP_TOKEN` is wrong
  or revoked. A `missing_scope` error means the app-level token lacks `connections:write`.
- `SLACK_APP_TOKEN must be an app-level token`: the value starts with something other than
  `xapp-`. The bot token (`xoxb-`) belongs in `SLACK_BOT_TOKEN`.
- You run `/new-sheet` and no `slackCommand` line appears: Slack is not delivering commands over
  the socket. Confirm Socket Mode is enabled in the Slack app and the app is running.
- `GET /oauth2callback`, status `400`: the authorization link was expired, already used, or
  invalid. Run `/new-sheet` again for a new link.
- Any other path, status `404`: expected. The app has no other endpoints.

## Security

- Slack commands arrive over a WebSocket the app opens to Slack, authenticated by the
  app-level token. The app has no public Slack endpoint, so there are no HTTP requests to
  forge and no signatures to verify. Anyone holding `SLACK_APP_TOKEN` could open a connection
  as the app, so keep it secret and revoke it in the Slack app settings if it is exposed.
- Each Google authorization link uses a random, single-use `state` that expires
  after 10 minutes, is stored only as a hash, and is bound to the Slack user it was
  sent to. PKCE is used for the code exchange. A user has one pending link at a time.
- Only the Google refresh token is stored, encrypted with AES-256-GCM and tied to
  the Slack user ID.
- Sheet names are limited to 100 characters, escaped for Drive queries and Slack
  messages, and internal error details are logged rather than shown in Slack.
- Do not commit `.env` or the token database files.

The authorization link is delivered as a message only the requesting user sees; anyone
who obtains that link within its lifetime could complete it with their own Google
account, so users shouldn't share it.

## Tests

Run `npm test`. Tests run the app against a fake Slack: a local WebSocket server stands in
for Slack's Socket Mode endpoint, and the real Bolt client connects to it, so commands travel
the same path as in production. Slack's HTTP API, Google, and ngrok are mocked and DuckDB is
in memory, so no credentials or public tunnel are used.
