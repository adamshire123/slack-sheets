import express from "express";
import dotenv from "dotenv";
import { google } from "googleapis";
import fetch from "node-fetch";

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;

// Slack sends x-www-form-urlencoded
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

// In-memory token store (keyed by Slack user_id)
const userTokens = {};

// Google OAuth2 client settings
const SCOPES = [
    "https://www.googleapis.com/auth/drive.file",

];

function createOAuth2Client() {
    return new google.auth.OAuth2(
        process.env.GOOGLE_CLIENT_ID,
        process.env.GOOGLE_CLIENT_SECRET,
        `${process.env.BASE_URL}/oauth2callback`
    );
}

// Generate OAuth URL for a Slack user
function getAuthUrl(slackUserId) {
    const oauth2Client = createOAuth2Client();
    return oauth2Client.generateAuthUrl({
        access_type: "offline",
        prompt: "consent",
        scope: SCOPES,
        state: slackUserId, // pass slack user_id through state
    });
}

// Helper to respond asynchronously to Slack
async function respondToSlack(responseUrl, message) {
    await fetch(responseUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(message),
    });
}

/**
 * Slash command endpoint
 */
app.post("/slack/new-sheet", async (req, res) => {
    const { user_id, user_name, text, response_url } = req.body;

    // Immediate Slack response to avoid timeout
    res.status(200).send("🧾 Working on your sheet…");

    // Check if user has tokens
    if (!userTokens[user_id]) {
        const authUrl = getAuthUrl(user_id);
        await respondToSlack(response_url, {
            text: `⚠️ @${user_name}, please authorize the app to create sheets: ${authUrl}`,
        });
        return;
    }

    const oauth2Client = createOAuth2Client();
    oauth2Client.setCredentials(userTokens[user_id]);

    const drive = google.drive({ version: "v3", auth: oauth2Client });
    const sheets = google.sheets({ version: "v4", auth: oauth2Client });

    try {
        const sheetName = text?.trim();
        if (!sheetName) {
            await respondToSlack(response_url, {
                text: "❌ You must provide a sheet name, e.g., `/new-sheet My Sheet`",
            });
            return;
        }

        const folderId = process.env.GOOGLE_FOLDER_ID;

        // Check for existing sheet
        const existing = await drive.files.list({
            q: `
        mimeType='application/vnd.google-apps.spreadsheet'
        and name='${sheetName.replace(/'/g, "\\'")}'
        and '${folderId}' in parents
        and trashed=false
      `,
            fields: "files(id, name)",
        });

        if (existing.data.files.length > 0) {
            await respondToSlack(response_url, {
                text: `⚠️ A sheet named *${sheetName}* already exists.`,
            });
            return;
        }

        // Create new sheet
        const spreadsheet = await sheets.spreadsheets.create({
            requestBody: { properties: { title: sheetName } },
        });

        const fileId = spreadsheet.data.spreadsheetId;

        // Move to shared folder
        await drive.files.update({
            fileId,
            addParents: folderId,
            removeParents: "root",
            fields: "id, parents",
        });

        const sheetUrl = `https://docs.google.com/spreadsheets/d/${fileId}`;
        await respondToSlack(response_url, {
            text: `✅ *${sheetName}* created by @${user_name}\n${sheetUrl}`,
        });
    } catch (err) {
        console.error("Error creating sheet:", err);
        await respondToSlack(response_url, {
            text: "❌ Something went wrong creating the sheet.",
        });
    }
});

/**
 * OAuth2 callback endpoint
 */
app.get("/oauth2callback", async (req, res) => {
    const { code, state: slackUserId } = req.query;

    if (!code || !slackUserId) {
        return res.status(400).send("Missing code or state");
    }

    const oauth2Client = createOAuth2Client();

    try {
        const { tokens } = await oauth2Client.getToken(code);
        userTokens[slackUserId] = tokens; // store tokens for this Slack user

        res.send(
            "✅ Authorization successful! You can now go back to Slack and use /new-sheet."
        );
    } catch (err) {
        console.error("OAuth2 callback error:", err);
        res.status(500).send("❌ Authorization failed");
    }
});

app.listen(PORT, () => {
    console.log(`🚀 Server running on ${process.env.BASE_URL}`);
});
