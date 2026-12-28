import crypto from "crypto";
import express from "express";
import { forward } from "@ngrok/express";
import { google } from "googleapis";
import duckdb from "duckdb";
import dotenv from "dotenv";

dotenv.config();

const app = express();
app.use(express.urlencoded({ extended: false, verify: (request, _response, buffer) => { request.rawBody = buffer.toString("utf8"); } }));
app.use(express.json({ verify: (request, _response, buffer) => { request.rawBody = buffer.toString("utf8"); } }));
app.use("/new-sheet", (req, res, next) => {
    if (req.method !== "POST") return next();
    const timestamp = req.get("x-slack-request-timestamp");
    const signature = req.get("x-slack-signature");
    if (!SLACK_SIGNING_SECRET || !/^\d+$/.test(timestamp || "") ||
        Math.abs(Date.now() / 1000 - Number(timestamp)) > 300 ||
        !/^v0=[a-f0-9]{64}$/.test(signature || "") || typeof req.rawBody !== "string") {
        return res.sendStatus(401);
    }
    const expected = "v0=" + crypto.createHmac("sha256", SLACK_SIGNING_SECRET)
        .update(`v0:${timestamp}:${req.rawBody}`).digest("hex");
    if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) {
        return res.sendStatus(401);
    }
    next();
});

const PORT = process.env.PORT || 3000;
let baseUrl;
const SHARED_FOLDER_ID = process.env.GOOGLE_FOLDER_ID;
const TRACKING_SPREADSHEET_ID = process.env.TRACKING_SPREADSHEET_ID;
const TRACKING_SHEET_TAB = process.env.TRACKING_SHEET_TAB || "Sheet1";
const SLACK_BOT_TOKEN = process.env.SLACK_BOT_TOKEN;
const SLACK_SIGNING_SECRET = process.env.SLACK_SIGNING_SECRET;

// Initialize DuckDB
const db = new duckdb.Database("./tokens.duckdb");
db.run(`
  CREATE TABLE IF NOT EXISTS user_tokens (
    slack_user_id TEXT PRIMARY KEY,
    access_token TEXT,
    refresh_token TEXT,
    expiry_date BIGINT
  )
`);

// Save tokens
async function saveTokens(slackUserId, tokens) {
    return new Promise((resolve, reject) => {
        db.run(`
    INSERT INTO user_tokens (slack_user_id, access_token, refresh_token, expiry_date)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(slack_user_id) DO UPDATE SET
      access_token=excluded.access_token,
      refresh_token=excluded.refresh_token,
      expiry_date=excluded.expiry_date
  `,
            slackUserId,
            tokens.access_token,
            tokens.refresh_token,
            tokens.expiry_date,
            (err) => {
                if (err) return reject(err);
                resolve();
            }
        );
    });
}

async function deleteTokens(slackUserId) {
    return new Promise((resolve, reject) => {
        db.run("DELETE FROM user_tokens WHERE slack_user_id = ?", slackUserId, (err) => {
            if (err) return reject(err);
            resolve();
        });
    });
}

// Get tokens
async function getTokens(slackUserId) {
    return new Promise((resolve, reject) => {
        db.all(
            `SELECT * FROM user_tokens WHERE slack_user_id = ?`,
            [slackUserId],
            (err, rows) => {
                if (err) return reject(err);
                if (!rows || rows.length === 0) return resolve(null);
                const row = rows[0];
                resolve({
                    access_token: row.access_token,
                    refresh_token: row.refresh_token,
                    expiry_date: row.expiry_date,
                });
            }
        );
    });
}

// OAuth2 client setup
function getOAuthClient() {
    return new google.auth.OAuth2(
        process.env.GOOGLE_CLIENT_ID,
        process.env.GOOGLE_CLIENT_SECRET,
        `${baseUrl}/oauth2callback`
    );
}

const SCOPES = ["https://www.googleapis.com/auth/drive.file"];

async function requestAuthorization(slackUserId, responseUrl, message) {
    const authUrl = getOAuthClient().generateAuthUrl({
        access_type: "offline",
        prompt: "consent",
        scope: SCOPES,
        state: slackUserId,
    });
    const response = await fetch(responseUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            response_type: "ephemeral",
            text: `${message} ${authUrl}`,
        }),
    });
    if (!response.ok) {
        throw new Error(`Failed to send Google authorization link to Slack (${response.status})`);
    }
}

// Slash command handler
app.post("/new-sheet", async (req, res) => {
    const { user_id, text, response_url } = req.body;

    // Immediate response to avoid dispatch_failed
    res.status(200).send();

    if (!user_id || !response_url) {
        console.error("Missing user_id or response_url in payload:", req.body);
        return;
    }

    // Require a sheet name
    const sheetName = text?.trim();
    if (!sheetName) {
        const msg = {
            response_type: "ephemeral",
            text: ":warning: You must provide a sheet name. Usage: `/new-sheet Sheet Name`",
        };
        await fetch(response_url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(msg),
        });
        return;
    }

    // Send a message in the channel that the request is being processed
    const startMsg = {
        response_type: "ephemeral",
        text: `🕒 Creating your sheet *${sheetName}*...`,
    };
    fetch(response_url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(startMsg),
    }).catch(console.error);

    try {
        let tokens = await getTokens(user_id);

        // If user hasn't authorized, send OAuth link
        if (!tokens) {
            await requestAuthorization(user_id, response_url, "Please authorize access to your Google Drive:");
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
            await requestAuthorization(user_id, response_url,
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
            await fetch(response_url, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(msg),
            });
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
        await fetch(response_url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(msg),
        });
    } catch (err) {
        console.error("Error creating sheet:", err.message);
        const errMsg = {
            response_type: "ephemeral",
            text: `Error creating sheet: ${err.message}`,
        };
        await fetch(response_url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(errMsg),
        });
    }
});

// OAuth2 callback
app.get("/oauth2callback", async (req, res) => {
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


// Your app and routes stay as they are. Start forwarding once it's listening:
app.listen(Number(PORT), async () => {
  try {
    const tunnel = await forward(Number(PORT));
    baseUrl = tunnel.url;
    console.log(`Available at: ${baseUrl}`);
    console.log(`Slack Request URL: ${baseUrl}/new-sheet`);
    console.log(`Google OAuth redirect URI: ${baseUrl}/oauth2callback`);
  } catch (err) {
    console.error("Failed to start ngrok tunnel:", err.message);
  }
});
