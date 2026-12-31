import { App } from "@slack/bolt";
import { createServer } from "node:http";
import { DuckDBInstance } from "@duckdb/node-api";
import { forward } from "@ngrok/express";
import { google } from "googleapis";
import dotenv from "dotenv";
import {
    createOAuthState,
    decryptToken,
    encryptToken,
    escapeDriveQueryValue,
    escapeSlackText,
    hashOAuthState,
    loadEncryptionKey,
} from "./security.js";

dotenv.config();

// The public origin Google redirects the browser to after authorization. When unset, a local
// ngrok tunnel is started instead and its URL is used. Slack commands don't need it: they
// arrive over the outbound Socket Mode connection.
function parsePublicUrl(value) {
    if (!value) return undefined;
    let url;
    try {
        url = new URL(value);
    } catch {
        url = undefined;
    }
    const isLocal = url && ["localhost", "127.0.0.1"].includes(url.hostname);
    if (!url || (url.protocol !== "https:" && !(isLocal && url.protocol === "http:")) ||
        url.pathname !== "/" || url.search || url.hash || url.username || url.password) {
        throw new Error("PUBLIC_URL must be an https URL with no path, such as https://example.sipb.cloud");
    }
    return url.origin;
}

const PORT = process.env.PORT || 3000;
let baseUrl = parsePublicUrl(process.env.PUBLIC_URL?.trim());
const SHARED_FOLDER_ID = process.env.GOOGLE_FOLDER_ID;
const TRACKING_SPREADSHEET_ID = process.env.TRACKING_SPREADSHEET_ID;
const TRACKING_SHEET_TAB = process.env.TRACKING_SHEET_TAB || "Sheet1";
const SLACK_BOT_TOKEN = process.env.SLACK_BOT_TOKEN;
const SLACK_APP_TOKEN = process.env.SLACK_APP_TOKEN;
const MAX_SHEET_NAME_LENGTH = 100;
const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;
const MAX_OAUTH_STATE_LENGTH = 128;
const ADD_URL_TO_SHEET = /^(1|true|yes)$/i.test(process.env.ADD_URL_TO_SHEET ?? "");
const NEW_SHEET_MODAL = "new_sheet_modal";
const PUZZLE_URL_BLOCK = "puzzle_url";
const PUZZLE_URL_ACTION = "url";

if (!SLACK_BOT_TOKEN || !SLACK_APP_TOKEN) {
    throw new Error("SLACK_BOT_TOKEN and SLACK_APP_TOKEN must be configured");
}
if (!SLACK_APP_TOKEN.startsWith("xapp-")) {
    throw new Error("SLACK_APP_TOKEN must be an app-level token (it starts with xapp-), not the bot token");
}
const tokenKey = loadEncryptionKey(process.env.TOKEN_ENCRYPTION_KEY);
// The key is accepted as raw JSON or base64-encoded JSON, which avoids quoting problems in hosting configs.
function parseServiceAccountKey(value) {
    let key;
    try {
        const text = value.trim();
        key = JSON.parse(text.startsWith("{") ? text : Buffer.from(text, "base64").toString("utf8"));
    } catch {
        key = undefined;
    }
    if (!key?.client_email || !key.private_key) {
        throw new Error("GOOGLE_SERVICE_ACCOUNT_KEY must be the service account's JSON key, raw or base64-encoded");
    }
    return key;
}
const serviceAccountCredentials = parseServiceAccountKey(process.env.GOOGLE_SERVICE_ACCOUNT_KEY);

// Slack delivers commands over an outbound WebSocket authenticated by the app-level token, so
// there is no public command endpoint to forge and no request signature to verify.
const app = new App({
    token: SLACK_BOT_TOKEN,
    appToken: SLACK_APP_TOKEN,
    socketMode: true,
    deferInitialization: true,
});

app.error(async (error) => {
    console.error("Slack command failed:", error.message);
});

// Log which command arrived (never its text, which users type freely).
app.use(async ({ body, next }) => {
    if (body?.command) console.log(JSON.stringify({ slackCommand: body.command }));
    await next();
});

// Initialize DuckDB
const db = await DuckDBInstance.create("./tokens.duckdb");
const setupConnection = await db.connect();
try {
    await setupConnection.run(`
  CREATE TABLE IF NOT EXISTS user_tokens (
    slack_user_id TEXT PRIMARY KEY,
    refresh_token TEXT NOT NULL
  )
`);
    await setupConnection.run(`
  CREATE TABLE IF NOT EXISTS oauth_states (
    state_hash TEXT PRIMARY KEY,
    slack_user_id TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    expires_at BIGINT NOT NULL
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

async function saveTokens(slackUserId, refreshToken) {
    await withConnection((connection) => connection.run(`
    INSERT INTO user_tokens (slack_user_id, refresh_token)
    VALUES (?, ?)
    ON CONFLICT(slack_user_id) DO UPDATE SET
      refresh_token=excluded.refresh_token
  `, [slackUserId, encryptToken(tokenKey, refreshToken, slackUserId)]));
}

async function deleteTokens(slackUserId) {
    await withConnection((connection) =>
        connection.run("DELETE FROM user_tokens WHERE slack_user_id = ?", [slackUserId]));
}

async function getTokens(slackUserId) {
    return withConnection(async (connection) => {
        const reader = await connection.runAndReadAll(
            `SELECT refresh_token FROM user_tokens WHERE slack_user_id = ?`,
            [slackUserId]
        );
        const row = reader.getRowObjects()[0];
        if (!row?.refresh_token) return null;
        try {
            return { refresh_token: decryptToken(tokenKey, row.refresh_token, slackUserId) };
        } catch (err) {
            // Treated as unauthorized; the row is overwritten when the user authorizes again.
            console.warn(`${err.message}; requesting authorization again.`);
            return null;
        }
    });
}

// A user has at most one pending authorization, so the table can't grow unbounded.
const oauthStateWrites = new Map();
async function storeOAuthState(stateHash, slackUserId, codeVerifier) {
    const previous = oauthStateWrites.get(slackUserId) ?? Promise.resolve();
    const write = previous.catch(() => {}).then(() => withConnection(async (connection) => {
        await connection.run(
            "DELETE FROM oauth_states WHERE expires_at <= ? OR slack_user_id = ?",
            [Date.now(), slackUserId]
        );
        await connection.run(
            "INSERT INTO oauth_states (state_hash, slack_user_id, code_verifier, expires_at) VALUES (?, ?, ?, ?)",
            [stateHash, slackUserId, codeVerifier, Date.now() + OAUTH_STATE_TTL_MS]
        );
    }));
    oauthStateWrites.set(slackUserId, write);
    try {
        await write;
    } finally {
        if (oauthStateWrites.get(slackUserId) === write) {
            oauthStateWrites.delete(slackUserId);
        }
    }
}

// Deleting and reading in one statement makes each state usable exactly once.
async function consumeOAuthState(state) {
    return withConnection(async (connection) => {
        const reader = await connection.runAndReadAll(
            "DELETE FROM oauth_states WHERE state_hash = ? AND expires_at > ? " +
            "RETURNING slack_user_id, code_verifier",
            [hashOAuthState(state), Date.now()]
        );
        return reader.getRowObjects()[0] ?? null;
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

// Users only grant drive.file, which lets the app create sheets but only lists files that the same
// user created, so it can't see other users' sheets. The duplicate-name check therefore runs as a
// service account that has the shared folder shared with it; sheets created inside the folder
// inherit that access.
const SCOPES = ["https://www.googleapis.com/auth/drive.file"];
const duplicateCheckAuth = new google.auth.GoogleAuth({
    credentials: serviceAccountCredentials,
    scopes: ["https://www.googleapis.com/auth/drive.metadata.readonly"],
});
const checkDrive = google.drive({ version: "v3", auth: duplicateCheckAuth });

// Names currently being created. Drive doesn't enforce unique names, so two simultaneous requests
// could both pass the existence check; this closes that gap within this process.
const sheetNamesInProgress = new Set();

async function requestAuthorization(slackUserId, respond, message) {
    const oauth2Client = getOAuthClient();
    const { state, stateHash } = createOAuthState();
    const { codeVerifier, codeChallenge } = await oauth2Client.generateCodeVerifierAsync();
    await storeOAuthState(stateHash, slackUserId, codeVerifier);
    const authUrl = oauth2Client.generateAuthUrl({
        access_type: "offline",
        prompt: "consent",
        scope: SCOPES,
        state,
        code_challenge_method: "S256",
        code_challenge: codeChallenge,
    });
    await respond({
        response_type: "ephemeral",
        text: `${message} ${authUrl}`,
    });
}

// A sheet is named after the last path segment of the puzzle URL, e.g.
// https://puzzles.mit.edu/2026/hunt/puzzles/lights_down_mode/ becomes lights_down_mode.
function parsePuzzleUrl(value) {
    let url;
    try {
        url = new URL(value.trim());
    } catch {
        return { error: "Enter a valid puzzle URL, such as https://puzzles.mit.edu/2026/hunt/puzzles/lights_down_mode/" };
    }
    if (url.protocol !== "https:" && url.protocol !== "http:") {
        return { error: "The URL must start with http:// or https://" };
    }
    const segment = url.pathname.split("/").filter(Boolean).at(-1);
    if (!segment) {
        return { error: "The URL has no puzzle name in its path." };
    }
    let name;
    try {
        name = decodeURIComponent(segment).trim();
    } catch {
        name = segment;
    }
    const nameError = validateSheetName(name);
    return nameError ? { error: nameError } : { sheetName: name, puzzleUrl: value.trim() };
}

function validateSheetName(sheetName) {
    if (!sheetName) return "You must provide a sheet name.";
    if (sheetName.length > MAX_SHEET_NAME_LENGTH || /[\u0000-\u001f\u007f]/.test(sheetName)) {
        return `Sheet names can be at most ${MAX_SHEET_NAME_LENGTH} characters and can't contain control characters.`;
    }
    return null;
}

function newSheetModal(puzzleUrl, privateMetadata) {
    const parsed = puzzleUrl.trim() ? parsePuzzleUrl(puzzleUrl) : null;
    return {
        type: "modal",
        callback_id: NEW_SHEET_MODAL,
        private_metadata: privateMetadata,
        title: { type: "plain_text", text: "New puzzle sheet" },
        submit: { type: "plain_text", text: "Create sheet" },
        close: { type: "plain_text", text: "Cancel" },
        blocks: [{
            type: "input",
            block_id: PUZZLE_URL_BLOCK,
            dispatch_action: true,
            label: { type: "plain_text", text: "Puzzle URL" },
            element: {
                type: "plain_text_input",
                action_id: PUZZLE_URL_ACTION,
                dispatch_action_config: { trigger_actions_on: ["on_character_entered"] },
                placeholder: { type: "plain_text", text: "https://puzzles.mit.edu/2026/hunt/puzzles/lights_down_mode/" },
                ...(puzzleUrl ? { initial_value: puzzleUrl } : {}),
            },
        }, {
            type: "section",
            text: {
                type: "plain_text",
                text: `Sheet name\n${parsed ? (parsed.error ?? parsed.sheetName) : "Enter a puzzle URL to preview the sheet name."}`,
                emoji: false,
            },
        }],
    };
}

// Modal submissions have no respond(), so replies go to the slash command's response_url, which
// the modal carries in its private_metadata.
function respondToUrl(responseUrl) {
    return async (message) => {
        const response = await fetch(responseUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(message),
        });
        if (!response.ok) throw new Error(`Slack response_url returned ${response.status}`);
    };
}

async function createSheet({ userId, sheetName, puzzleUrl, respond }) {
    const displayName = escapeSlackText(sheetName);

    // Send a message in the channel that the request is being processed
    const startMsg = {
        response_type: "ephemeral",
        text: `🕒 Creating your sheet *${displayName}*...`,
    };
    try {
        await respond(startMsg);
        let tokens = await getTokens(userId);

        // If user hasn't authorized, send OAuth link
        if (!tokens) {
            await requestAuthorization(userId, respond, "Please authorize access to your Google Drive:");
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
            await deleteTokens(userId);
            await requestAuthorization(userId, respond,
                "Your Google authorization expired or was revoked. Please authorize again, then rerun /new-sheet:");
            return;
        }

        const drive = google.drive({ version: "v3", auth: oauth2Client });

        const nameKey = sheetName.normalize("NFC").toLowerCase();
        if (sheetNamesInProgress.has(nameKey)) {
            await respond({
                response_type: "ephemeral",
                text: `⚠️ A sheet named *${displayName}* already exists.`,
            });
            return;
        }
        sheetNamesInProgress.add(nameKey);
        let file;
        try {
            // Check for existing sheet
            const existingFiles = await checkDrive.files.list({
                q: `'${SHARED_FOLDER_ID}' in parents and name='${escapeDriveQueryValue(sheetName)}' and mimeType='application/vnd.google-apps.spreadsheet' and trashed=false`,
                fields: "files(id, name)",
                supportsAllDrives: true,
                includeItemsFromAllDrives: true,
            });

            if (existingFiles.data.files.length > 0) {
                const msg = {
                    response_type: "ephemeral",
                    text: `⚠️ A sheet named *${displayName}* already exists.`,
                };
                await respond(msg);
                return;
            }

            // Create new sheet in shared folder
            file = await drive.files.create({
                resource: {
                    name: sheetName,
                    mimeType: "application/vnd.google-apps.spreadsheet",
                    parents: [SHARED_FOLDER_ID],
                },
                fields: "id, name, webViewLink",
                supportsAllDrives: true,
            });
        } finally {
            sheetNamesInProgress.delete(nameKey);
        }

        let text = `:page_facing_up: New sheet created *${displayName}*: ${file.data.webViewLink}`;
        if (ADD_URL_TO_SHEET && puzzleUrl) {
            try {
                await google.sheets({ version: "v4", auth: oauth2Client }).spreadsheets.values.update({
                    spreadsheetId: file.data.id,
                    range: "A1",
                    valueInputOption: "USER_ENTERED",
                    requestBody: { values: [[puzzleUrl]] },
                });
            } catch (err) {
                console.error("Error adding the puzzle URL to the sheet:", err.message);
                text += "\n:warning: The sheet was created, but the puzzle URL couldn't be added to its first row.";
            }
        }
        await respond({ response_type: "in_channel", text });
    } catch (err) {
        console.error("Error creating sheet:", err.message);
        const errMsg = {
            response_type: "ephemeral",
            text: "Error creating sheet. Please try again, and ask the app administrator to check the logs if it keeps failing.",
        };
        await respond(errMsg);
    }
}

// Slash command handler: `/new-sheet` opens a modal for the puzzle URL, `/new-sheet <url>` opens
// it prefilled with that URL, and `/new-sheet Name` creates a sheet with that exact name.
app.command("/new-sheet", async ({ command, ack, respond, client }) => {
    const { user_id, text, response_url, trigger_id } = command;

    // Immediate response to avoid dispatch_failed
    await ack();

    if (!user_id || !response_url) {
        console.error("Missing user_id or response_url in Slack command");
        return;
    }

    const sheetName = text?.trim();
    // Text that starts with http(s):// is a puzzle URL; Slack may wrap links as <url> or <url|label>.
    const linkText = sheetName?.replace(/^<([^|>]+)(?:\|[^>]*)?>$/, "$1");
    const isPuzzleUrl = Boolean(linkText) && /^https?:\/\//i.test(linkText);
    if (!sheetName || isPuzzleUrl) {
        try {
            await client.views.open({
                trigger_id,
                view: newSheetModal(isPuzzleUrl ? linkText : "", JSON.stringify({ responseUrl: response_url })),
            });
        } catch (err) {
            console.error("Error opening the new sheet form:", err.message);
            await respond({
                response_type: "ephemeral",
                text: "Couldn't open the form. Try again, or use `/new-sheet Sheet Name`.",
            });
        }
        return;
    }
    const nameError = validateSheetName(sheetName);
    if (nameError) {
        await respond({ response_type: "ephemeral", text: `:warning: ${nameError}` });
        return;
    }
    await createSheet({ userId: user_id, sheetName, respond });
});

app.action({ block_id: PUZZLE_URL_BLOCK, action_id: PUZZLE_URL_ACTION }, async ({ ack, body, client }) => {
    await ack();
    if (body.view?.callback_id !== NEW_SHEET_MODAL) return;
    const view = body.view;
    const puzzleUrl = view.state.values[PUZZLE_URL_BLOCK]?.[PUZZLE_URL_ACTION]?.value ?? "";
    try {
        await client.views.update({
            view_id: view.id,
            hash: view.hash,
            view: newSheetModal(puzzleUrl, view.private_metadata),
        });
    } catch (err) {
        console.error("Error updating the sheet name preview:", err.message);
    }
});

app.view(NEW_SHEET_MODAL, async ({ ack, view, body }) => {
    const parsed = parsePuzzleUrl(view.state.values[PUZZLE_URL_BLOCK]?.[PUZZLE_URL_ACTION]?.value ?? "");
    if (parsed.error) {
        await ack({ response_action: "errors", errors: { [PUZZLE_URL_BLOCK]: parsed.error } });
        return;
    }
    await ack();

    let responseUrl;
    try {
        responseUrl = new URL(JSON.parse(view.private_metadata).responseUrl);
        if (responseUrl.protocol !== "https:") throw new Error("not https");
    } catch {
        console.error("New sheet form is missing a valid response_url");
        return;
    }
    await createSheet({
        userId: body.user.id,
        sheetName: parsed.sheetName,
        puzzleUrl: parsed.puzzleUrl,
        respond: respondToUrl(responseUrl.href),
    });
});

// OAuth2 callback: Google redirects the user's browser here with the one-time state created in
// requestAuthorization. Returns the [status, text] to send back.
async function handleOAuthCallback(params) {
    const state = params.get("state");
    if (!state || state.length > MAX_OAUTH_STATE_LENGTH) {
        return [400, "Missing or invalid state"];
    }

    try {
        const pending = await consumeOAuthState(state);
        if (!pending) {
            return [400, "This authorization link is invalid or has expired. Run /new-sheet again."];
        }
        const code = params.get("code");
        if (params.get("error") || !code) {
            return [400, "Google authorization was not granted. Run /new-sheet to try again."];
        }

        const { tokens } = await getOAuthClient().getToken({ code, codeVerifier: pending.code_verifier });
        if (!tokens.refresh_token) {
            return [400, "Google did not return offline access. Run /new-sheet to try again."];
        }
        await saveTokens(pending.slack_user_id, tokens.refresh_token);
        return [200, "✅ Authorization successful! You can now use /new-sheet in Slack."];
    } catch (err) {
        console.error("Failed to get Google tokens:", err.message);
        return [500, "Failed to get tokens"];
    }
}


// One line per HTTP request, so it is visible whether Google's redirects arrive and what status
// they get. Query strings, headers, and bodies are never logged: they can hold OAuth codes.
function logRequest(req, res) {
    const started = Date.now();
    res.on("finish", () => {
        console.log(JSON.stringify({
            request: `${req.method} ${req.url.split("?")[0].slice(0, 200)}`,
            status: res.statusCode,
            ms: Date.now() - started,
        }));
    });
}

function respondText(res, status, text) {
    res.writeHead(status, {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    });
    res.end(text);
}

// This server exists only for the Google OAuth redirect. It has no Slack endpoint: Slack
// commands arrive over the Socket Mode connection instead.
const httpServer = createServer(async (req, res) => {
    logRequest(req, res);
    let url;
    try {
        url = new URL(req.url, "http://localhost");
    } catch {
        return respondText(res, 400, "Bad request");
    }
    if (req.method === "GET" && url.pathname === "/oauth2callback") {
        const [status, text] = await handleOAuthCallback(url.searchParams);
        return respondText(res, status, text);
    }
    respondText(res, 404, "Not found");
});

function listen() {
    return new Promise((resolve, reject) => {
        httpServer.once("error", reject);
        httpServer.listen(Number(PORT), () => {
            httpServer.off("error", reject);
            resolve();
        });
    });
}

let tunnel;

// Safe to call at any point during startup: closes whatever has been opened so far, so the
// process can exit instead of hanging on a half-started app.
async function shutdown() {
    await app.stop().catch((err) => console.error("Failed to stop Slack connection:", err.message));
    await tunnel?.close().catch(() => {});
    if (httpServer.listening) {
        await new Promise((resolve) => httpServer.close(resolve));
    }
}

async function fail(message, err) {
    console.error(`${message}: ${err.message}`);
    process.exitCode = 1;
    await shutdown();
}

async function start() {
    try {
        await app.init(); // verifies the bot token
        await listen();
    } catch (err) {
        return fail("Failed to start Slack app", err);
    }
    // The public URL must be known before Slack can deliver a command that needs a Google link.
    if (!baseUrl) {
        try {
            tunnel = await forward(Number(PORT));
            baseUrl = tunnel.url;
        } catch (err) {
            return fail("Failed to start ngrok tunnel (set PUBLIC_URL, or NGROK_AUTHTOKEN for local development)", err);
        }
    }
    try {
        await app.start(); // opens the Socket Mode connection; rejects if the app token is invalid
    } catch (err) {
        return fail("Failed to start Slack app", err);
    }
    console.log("Connected to Slack with Socket Mode; no Slack Request URL is needed.");
    console.log(`Available at: ${baseUrl}`);
    console.log(`Google OAuth redirect URI: ${baseUrl}/oauth2callback`);
}

await start();
