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
- `NGROK_AUTHTOKEN`: ngrok account authtoken.
- `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`: Google OAuth web client credentials.
- `GOOGLE_FOLDER_ID`: destination Drive folder ID.
- `PORT`: optional local port, defaulting to `3000`.

Enable the Google Drive API and configure the Google OAuth consent screen for
the `https://www.googleapis.com/auth/drive.file` scope. This scope only grants
access to eligible app-created or explicitly authorized files, not arbitrary
existing Drive content; the destination folder must be accessible to the app.

Run `npm start`. The app starts its own ngrok tunnel and prints:

- **Slack Request URL**: configure this for `/new-sheet` in Slack's Slash Commands.
- **Google OAuth redirect URI**: register this exact URI on the Google web client.

Keep the Slack `commands` scope and install the app in your workspace. Replies
use `response_url`, so this flow does not need `chat:write`. No separate
`ngrok http` process or `BASE_URL` setting is needed.

On first use, follow the Google authorization link, then rerun `/new-sheet`.
Expired or revoked Google authorization prompts you to authorize again.

Do not commit `.env` or the token database files. Google tokens are stored
unencrypted, and the Google OAuth flow still needs validated, random `state`
values before production use. Bolt's verification protects Slack requests,
not the Google OAuth callback.

## Tests

Run `npm test`. Tests exercise Bolt's HTTP receiver locally with in-memory
DuckDB and mocked external services; no credentials or public tunnel are used.
