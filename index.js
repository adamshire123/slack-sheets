import express from "express";
import dotenv from "dotenv";
import { google } from "googleapis";
import fetch from "node-fetch"; // required if Node < 18

dotenv.config();

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Slack slash command endpoint
app.post("/slack/new-sheet", async (req, res) => {
    const { text, user_name, response_url } = req.body;
    const sheetTitle = text || `Slack Sheet by ${user_name}`;

    // 1️⃣ Respond immediately to Slack to avoid timeout
    res.json({
        response_type: "ephemeral",
        text: `🕒 Creating your sheet "${sheetTitle}"...`,
    });

    // 2️⃣ Perform sheet creation asynchronously
    try {
        const sheetUrl = await createSheet(sheetTitle);

        // 3️⃣ Send follow-up message with the sheet URL
        await fetch(response_url, {
            method: "POST",
            headers: { "Content-type": "application/json" },
            body: JSON.stringify({
                response_type: "in_channel", // public in channel
                text: sheetUrl,
            }),
        });
    } catch (err) {
        console.error("Error creating sheet:", err);
        await fetch(response_url, {
            method: "POST",
            headers: { "Content-type": "application/json" },
            body: JSON.stringify({
                response_type: "ephemeral", // only visible to user
                text: `❌ Could not create sheet: ${err.message}`,
            }),
        });
    }
});

// Function to create a sheet or return existing one if duplicate
async function createSheet(title) {
    const oAuth2Client = new google.auth.OAuth2(
        process.env.CLIENT_ID,
        process.env.CLIENT_SECRET
    );

    oAuth2Client.setCredentials({
        refresh_token: process.env.REFRESH_TOKEN,
    });

    const sheets = google.sheets({ version: "v4", auth: oAuth2Client });
    const drive = google.drive({ version: "v3", auth: oAuth2Client });

    // 0️⃣ Check if a sheet with the same name exists in the shared folder
    const existingFiles = await drive.files.list({
        q: `'${process.env.SHEET_FOLDER_ID}' in parents and name='${title}' and mimeType='application/vnd.google-apps.spreadsheet' and trashed=false`,
        fields: "files(id, name)",
    });

    if (existingFiles.data.files.length > 0) {
        const existingFile = existingFiles.data.files[0];
        return `⚠️ A sheet with that name already exists: https://docs.google.com/spreadsheets/d/${existingFile.id}`;
    }

    // 1️⃣ Create a new sheet
    const sheetResponse = await sheets.spreadsheets.create({
        requestBody: { properties: { title } },
    });

    const fileId = sheetResponse.data.spreadsheetId;

    // 2️⃣ Move the sheet into the shared folder
    if (process.env.SHEET_FOLDER_ID) {
        await drive.files.update({
            fileId,
            addParents: process.env.SHEET_FOLDER_ID,
            removeParents: "root",
            fields: "id, parents",
        });
    }

    return `📄 New sheet created: https://docs.google.com/spreadsheets/d/${fileId}`;
}

// Start server
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Slack Sheets bot running on port ${PORT}`);
});
