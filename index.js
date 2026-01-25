import express from "express";
import bodyParser from "body-parser";
import { google } from "googleapis";
import duckdb from "duckdb";
import dotenv from "dotenv";

dotenv.config();

const app = express();
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());

const PORT = process.env.PORT || 3000;
const BASE_URL = process.env.BASE_URL; // e.g., ngrok URL
const SHARED_FOLDER_ID = process.env.GOOGLE_FOLDER_ID;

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
    const stmt = db.prepare(`
    INSERT INTO user_tokens (slack_user_id, access_token, refresh_token, expiry_date)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(slack_user_id) DO UPDATE SET
      access_token=excluded.access_token,
      refresh_token=excluded.refresh_token,
      expiry_date=excluded.expiry_date
  `);
    stmt.run(
        slackUserId,
        tokens.access_token,
        tokens.refresh_token,
        tokens.expiry_date
    );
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
        `${BASE_URL}/oauth2callback`
    );
}

const SCOPES = ["https://www.googleapis.com/auth/drive.file"];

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
            const oauth2Client = getOAuthClient();
            const authUrl = oauth2Client.generateAuthUrl({
                access_type: "offline",
                scope: SCOPES,
                state: user_id, // pass Slack user_id
            });

            const authMsg = {
                response_type: "ephemeral", // only visible to user
                text: `Please authorize access to your Google Drive: ${authUrl}`,
            };
            await fetch(response_url, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(authMsg),
            });
            return;
        }

        // Set up OAuth2 client with stored tokens
        const oauth2Client = getOAuthClient();
        oauth2Client.setCredentials(tokens);

        // Refresh access token if needed
        const accessToken = await oauth2Client.getAccessToken();
        oauth2Client.setCredentials({ access_token: accessToken.token });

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
        console.error("Error creating sheet:", err);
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
        console.error(err);
        res.status(500).send("Failed to get tokens");
    }
});

app.listen(PORT, () => {
    console.log(`Server running on ${BASE_URL}`);
});
