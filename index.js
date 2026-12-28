import { App, ExpressReceiver } from "@slack/bolt";
import { DuckDBInstance } from "@duckdb/node-api";
import { forward } from "@ngrok/express";
import { google } from "googleapis";
import dotenv from "dotenv";

dotenv.config();

const PORT = process.env.PORT || 3000;
let baseUrl;
const SHARED_FOLDER_ID = process.env.GOOGLE_FOLDER_ID;
const TRACKING_SPREADSHEET_ID = process.env.TRACKING_SPREADSHEET_ID;
const TRACKING_SHEET_TAB = process.env.TRACKING_SHEET_TAB || "Sheet1";
const SLACK_BOT_TOKEN = process.env.SLACK_BOT_TOKEN;
const SLACK_SIGNING_SECRET = process.env.SLACK_SIGNING_SECRET;

if (!SLACK_BOT_TOKEN || !SLACK_SIGNING_SECRET) {
    throw new Error("SLACK_BOT_TOKEN and SLACK_SIGNING_SECRET must be configured");
}

const receiver = new ExpressReceiver({
    signingSecret: SLACK_SIGNING_SECRET,
    endpoints: "/new-sheet",
});
const app = new App({
    token: SLACK_BOT_TOKEN,
    receiver,
    deferInitialization: true,
});

app.error(async (error) => {
    console.error("Slack command failed:", error.message);
});

// Initialize DuckDB
const db = await DuckDBInstance.create("./tokens.duckdb");
const setupConnection = await db.connect();
try {
    await setupConnection.run(`
  CREATE TABLE IF NOT EXISTS user_tokens (
    slack_user_id TEXT PRIMARY KEY,
    access_token TEXT,
    refresh_token TEXT,
    expiry_date BIGINT
  )
`);
} finally {
    setupConnection.closeSync();
}

async function withConnection(operation) {
    const connection = await db.connect();
    try {
        return await operation(connection);
    } finally {
        connection.closeSync();
    }
}

async function saveTokens(slackUserId, tokens) {
    await withConnection((connection) => connection.run(`
    INSERT INTO user_tokens (slack_user_id, access_token, refresh_token, expiry_date)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(slack_user_id) DO UPDATE SET
      access_token=excluded.access_token,
      refresh_token=excluded.refresh_token,
      expiry_date=excluded.expiry_date
  `, [
        slackUserId,
        tokens.access_token ?? null,
        tokens.refresh_token ?? null,
        tokens.expiry_date ?? null,
    ]));
}

async function deleteTokens(slackUserId) {
    await withConnection((connection) =>
        connection.run("DELETE FROM user_tokens WHERE slack_user_id = ?", [slackUserId]));
}

// Get tokens
async function getTokens(slackUserId) {
    return withConnection(async (connection) => {
        const reader = await connection.runAndReadAll(
            `SELECT * FROM user_tokens WHERE slack_user_id = ?`,
            [slackUserId]
        );
        const row = reader.getRowObjects()[0];
        if (!row) return null;
        const expiryDate = row.expiry_date === null ? null : Number(row.expiry_date);
        if (expiryDate !== null && !Number.isSafeInteger(expiryDate)) {
            throw new Error("Stored token expiry date is invalid");
        }
        return {
            access_token: row.access_token,
            refresh_token: row.refresh_token,
            expiry_date: expiryDate,
        };
    });
}

// OAuth2 client setup
function getOAuthClient() {
    return new google.auth.OAuth2({
        clientId: process.env.GOOGLE_CLIENT_ID,
        clientSecret: process.env.GOOGLE_CLIENT_SECRET,
        redirectUri: `${baseUrl}/oauth2callback`,
    });
}

const SCOPES = ["https://www.googleapis.com/auth/drive.file"];

async function requestAuthorization(slackUserId, respond, message) {
    const authUrl = getOAuthClient().generateAuthUrl({
        access_type: "offline",
        prompt: "consent",
        scope: SCOPES,
        state: slackUserId,
    });
    await respond({
        response_type: "ephemeral",
        text: `${message} ${authUrl}`,
    });
}

// Slash command handler
app.command("/new-sheet", async ({ command, ack, respond }) => {
    const { user_id, text, response_url } = command;

    // Immediate response to avoid dispatch_failed
    await ack();

    if (!user_id || !response_url) {
        console.error("Missing user_id or response_url in Slack command");
        return;
    }

    // Require a sheet name
    const sheetName = text?.trim();
    if (!sheetName) {
        const msg = {
            response_type: "ephemeral",
            text: ":warning: You must provide a sheet name. Usage: `/new-sheet Sheet Name`",
        };
        await respond(msg);
        return;
    }

    // Send a message in the channel that the request is being processed
    const startMsg = {
        response_type: "ephemeral",
        text: `🕒 Creating your sheet *${sheetName}*...`,
    };
    try {
        await respond(startMsg);
        let tokens = await getTokens(user_id);

        // If user hasn't authorized, send OAuth link
        if (!tokens) {
            await requestAuthorization(user_id, respond, "Please authorize access to your Google Drive:");
            return;
        }

        // Set up OAuth2 client with stored tokens
        const oauth2Client = getOAuthClient();
        oauth2Client.setCredentials(tokens);

        // Refresh access token if needed
        try {
            await oauth2Client.getAccessToken();
        } catch (err) {
            if (err.response?.data?.error !== "invalid_grant") throw err;
            console.warn("Google authorization is no longer valid; requesting authorization again.");
            await deleteTokens(user_id);
            await requestAuthorization(user_id, respond,
                "Your Google authorization expired or was revoked. Please authorize again, then rerun /new-sheet:");
            return;
        }

        const drive = google.drive({ version: "v3", auth: oauth2Client });


        // Check for existing sheet
        const existingFiles = await drive.files.list({
            q: `'${SHARED_FOLDER_ID}' in parents and name='${sheetName}' and mimeType='application/vnd.google-apps.spreadsheet'`,
            fields: "files(id, name)",
        });

        if (existingFiles.data.files.length > 0) {
            const msg = {
                response_type: "ephemeral",
                text: `⚠️ A sheet named *${sheetName}* already exists.`,
            };
            await respond(msg);
            return;
        }

        // Create new sheet in shared folder
        const file = await drive.files.create({
            resource: {
                name: sheetName,
                mimeType: "application/vnd.google-apps.spreadsheet",
                parents: [SHARED_FOLDER_ID],
            },
            fields: "id, name, webViewLink",
        });

        const msg = {
            response_type: "in_channel",
            text: `:page_facing_up: New sheet created *${sheetName}*: ${file.data.webViewLink}`,
        };
        await respond(msg);
    } catch (err) {
        console.error("Error creating sheet:", err.message);
        const errMsg = {
            response_type: "ephemeral",
            text: `Error creating sheet: ${err.message}`,
        };
        await respond(errMsg);
    }
});

// OAuth2 callback
receiver.router.get("/oauth2callback", async (req, res) => {
    const code = req.query.code;
    const slackUserId = req.query.state;

    if (!code || !slackUserId) return res.status(400).send("Missing code or state");

    const oauth2Client = getOAuthClient();
    try {
        const { tokens } = await oauth2Client.getToken(code);
        await saveTokens(slackUserId, tokens);
        res.send("✅ Authorization successful! You can now use /new-sheet in Slack.");
    } catch (err) {
        console.error("Failed to get Google tokens:", err.message);
        res.status(500).send("Failed to get tokens");
    }
});


async function start() {
    try {
        await app.init();
        await app.start(Number(PORT));
    } catch (err) {
        console.error("Failed to start Slack app:", err.message);
        process.exitCode = 1;
        return;
    }
    try {
        const tunnel = await forward(Number(PORT));
        baseUrl = tunnel.url;
        console.log(`Available at: ${baseUrl}`);
        console.log(`Slack Request URL: ${baseUrl}/new-sheet`);
        console.log(`Google OAuth redirect URI: ${baseUrl}/oauth2callback`);
    } catch (err) {
        console.error("Failed to start ngrok tunnel:", err.message);
    }
}

await start();
