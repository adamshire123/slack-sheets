# Slack Sheets

Create a Google Sheet in a configured Drive folder using `/new-sheet Sheet Name`.
Bolt for JavaScript verifies Slack requests and handles command acknowledgements
and replies. Google authorization is still per user, with tokens stored locally
in DuckDB.

## Configuration

Use Node.js 22 or later. Run `npm install`, then configure these values in `.env`:

- `SLACK_BOT_TOKEN`: Bot User OAuth Token from Slack's OAuth & Permissions page.
  Bolt uses it to verify the app's identity at startup.
- `SLACK_SIGNING_SECRET`: Signing Secret from Slack's Basic Information page.
- `TOKEN_ENCRYPTION_KEY`: base64-encoded 32-byte key used to encrypt stored Google
  refresh tokens. Generate one with `openssl rand -base64 32`. Keep it out of Git
  and back it up: if it is lost, users simply authorize Google again.
- `PUBLIC_URL`: the public `https://` origin Slack and Google use to reach the app,
  for example `https://NAME.sipb.cloud`. Set this when deploying. When it is unset,
  the app starts an ngrok tunnel for local development instead.
- `NGROK_AUTHTOKEN`: ngrok account authtoken, needed only for local development
  (when `PUBLIC_URL` is unset).
- `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`: Google OAuth web client credentials.
- `GOOGLE_FOLDER_ID`: destination Drive folder ID.
- `PORT`: optional local port, defaulting to `3000`.

Enable the Google Drive API and configure the Google OAuth consent screen for
the `https://www.googleapis.com/auth/drive.file` scope. This scope only grants
access to eligible app-created or explicitly authorized files, not arbitrary
existing Drive content; the destination folder must be accessible to the app.

Run `npm start`. It prints:

- **Slack Request URL**: configure this for `/new-sheet` in Slack's Slash Commands.
- **Google OAuth redirect URI**: register this exact URI on the Google web client.
  The client can have several redirect URIs, so local and deployed ones can coexist.

With `PUBLIC_URL` unset and no working ngrok tunnel, the app exits with an error
rather than running with broken authorization links. No separate `ngrok http`
process or `BASE_URL` setting is needed.

Keep the Slack `commands` scope and install the app in your workspace. Replies
use `response_url`, so this flow does not need `chat:write`.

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
            "SLACK_SIGNING_SECRET": "...",
            "TOKEN_ENCRYPTION_KEY": "...",
            "GOOGLE_CLIENT_ID": "...",
            "GOOGLE_CLIENT_SECRET": "...",
            "GOOGLE_FOLDER_ID": "..."
        },
        "network": "",
        "expose": ["NAME"],
        "exposeports": []
    }
}
```

`"network": ""` allows the outbound requests to Slack and Google that Hyades blocks by
default, and `expose` makes the site reachable without MIT login so Slack and Google can
call it. Then set the Slack slash command URL to `https://NAME.sipb.cloud/new-sheet` and
register `https://NAME.sipb.cloud/oauth2callback` as a Google redirect URI. Environment
values in the Hyades config are stored in plain text, so limit who can access that account.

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

Each request is logged as one JSON line with its method, path, status, and whether it carried
Slack's signature headers. Query strings, header values, and bodies are never logged, since they
can hold OAuth codes and signatures. On Hyades, read them with `logs NAME`.

- `POST /new-sheet`, status `200`, `slackHeaders: true`: a healthy Slack command.
- `POST /new-sheet`, status `401`: Slack's signature check failed. Bolt also logs the reason
  (`Signature mismatch`, `Timestamp is too old`, or `Some headers are missing`).
- `POST /some-other-path`, status `404`: the Request URL in Slack's slash command settings has
  the wrong path. It must end in `/new-sheet`.
- No line at all when you run the command: the request isn't reaching the app.

## Security

- Slack requests are verified by Bolt using the signing secret.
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

Run `npm test`. Tests exercise Bolt's HTTP receiver locally with in-memory
DuckDB and mocked external services; no credentials or public tunnel are used.
