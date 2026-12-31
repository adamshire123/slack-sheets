import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createServer, request as httpRequest } from "node:http";
import { readFile } from "node:fs/promises";
import { setTimeout } from "node:timers/promises";
import { test } from "node:test";
import vm from "node:vm";
import { App } from "@slack/bolt";
import { DuckDBInstance } from "@duckdb/node-api";
import { google } from "googleapis";
import { WebSocketServer } from "ws";
import * as security from "./security.js";

const source = await readFile(new URL("./index.js", import.meta.url), "utf8");

// Runs index.js against a fake Slack: a local WebSocket server stands in for Slack's Socket Mode
// endpoint, and the real Bolt Socket Mode client connects to it, so commands travel the same
// path they do in production. Slack's HTTP API and Google are mocked.
async function createFixture(t, { validBotToken = true, validAppToken = true, env = {}, tunnelFails = false } = {}) {
    const messages = [];
    const errors = [];
    const warnings = [];
    const logs = [];
    const events = [];
    const encodedKey = crypto.randomBytes(32).toString("base64");
    const key = security.loadEncryptionKey(encodedKey);
    const state = {
        refreshError: undefined, files: [], created: 0, authOptions: undefined, credentials: undefined,
        tokenRequest: undefined, tokens: undefined, listQuery: undefined, createdName: undefined, createError: undefined, listError: undefined, listGate: undefined, openedViews: [], updatedViews: [], viewUpdateError: undefined, sheetUpdates: [], sheetError: undefined,
    };
    let app;
    let db;
    let httpServer;
    let httpPort;
    let tunnel;
    let forwarded = false;
    let socket;
    const pendingAcks = new Map();
    const logger = {
        setLevel() {}, getLevel() { return "error"; }, setName() {},
        debug() {}, info() {}, warn() {}, error() {},
    };

    const slack = new WebSocketServer({ host: "127.0.0.1", port: 0 });
    await new Promise((resolve) => slack.once("listening", resolve));
    const slackUrl = `ws://127.0.0.1:${slack.address().port}/link`;
    slack.on("connection", (connection) => {
        socket = connection;
        events.push("slack-connected");
        connection.on("message", (data) => {
            const ack = JSON.parse(data.toString());
            pendingAcks.get(ack.envelope_id)?.(ack);
        });
        connection.send(JSON.stringify({
            type: "hello", num_connections: 1, debug_info: { host: "test" }, connection_info: { app_id: "A_TEST" },
        }));
    });

    const respondFetch = async (url, options) => {
        assert.equal(String(url), "https://example.test/response");
        messages.push(JSON.parse(options.body));
        return new Response("ok");
    };
    const json = (body) => new Response(JSON.stringify(body), { headers: { "Content-Type": "application/json" } });
    class TestApp extends App {
        constructor(options) {
            super({
                ...options,
                logger,
                clientOptions: {
                    fetch: async (url, options) => {
                        if (String(url).endsWith("/auth.test")) {
                            return json(validBotToken
                                ? { ok: true, bot_id: "B_TEST", user_id: "U_BOT" }
                                : { ok: false, error: "invalid_auth" });
                        }
                        if (String(url).endsWith("/apps.connections.open")) {
                            return json(validAppToken ? { ok: true, url: slackUrl } : { ok: false, error: "invalid_auth" });
                        }
                        if (String(url).endsWith("/views.open")) {
                            state.openedViews.push(Object.fromEntries(new URLSearchParams(options.body)));
                            return json({ ok: true });
                        }
                        if (String(url).endsWith("/views.update")) {
                            state.updatedViews.push(Object.fromEntries(new URLSearchParams(options.body)));
                            return json(state.viewUpdateError ? { ok: false, error: state.viewUpdateError } : { ok: true });
                        }
                        return respondFetch(url, options);
                    },
                },
            });
            app = this;
        }
        async stop() {
            if (this.stopped) return;
            this.stopped = true;
            await super.stop();
        }
    }
    class OAuth2 {
        constructor({ redirectUri }) {
            state.redirectUri = redirectUri;
        }
        async generateCodeVerifierAsync() {
            return { codeVerifier: "test-verifier", codeChallenge: "test-challenge" };
        }
        generateAuthUrl(options) {
            state.authOptions = options;
            return `https://accounts.google.com/test?state=${encodeURIComponent(options.state)}`;
        }
        setCredentials(credentials) { state.credentials = credentials; }
        async getAccessToken() {
            if (state.refreshError) throw state.refreshError;
            return { token: "test-access" };
        }
        async getToken(request) {
            state.tokenRequest = request;
            return { tokens: state.tokens ?? { access_token: "test-access", refresh_token: "test-refresh", expiry_date: 100 } };
        }
    }
    class GoogleAuth {
        constructor(options) { this.options = options; }
    }
    const exports = {
        "./security.js": security,
        "@slack/bolt": { App: TestApp },
        "node:http": {
            createServer: (handler) => {
                httpServer = createServer(handler);
                httpServer.once("listening", () => {
                    httpPort = httpServer.address().port;
                    events.push("http-listening");
                });
                return httpServer;
            },
        },
        "@ngrok/express": {
            forward: async (port) => {
                assert.equal(port, 0);
                forwarded = true;
                events.push("tunnel");
                if (tunnelFails) throw new Error("tunnel unavailable");
                tunnel = { url: `http://127.0.0.1:${httpPort}`, closed: false, async close() { tunnel.closed = true; } };
                return tunnel;
            },
        },
        googleapis: {
            google: {
                sheets: () => ({
                    spreadsheets: {
                        values: {
                            update: async (request) => {
                                if (state.sheetError) throw state.sheetError;
                                state.sheetUpdates.push(request);
                                return {};
                            },
                        },
                    },
                }),
                auth: { OAuth2, GoogleAuth },
                drive: ({ auth }) => ({
                    files: {
                        list: async ({ q }) => {
                            state.listQuery = q;
                            state.listAuth = auth;
                            if (state.listError) throw state.listError;
                            if (state.listGate) await state.listGate;
                            return { data: { files: state.files } };
                        },
                        create: async ({ resource }) => {
                            if (state.createError) throw state.createError;
                            state.created++;
                            state.createdName = resource.name;
                            return { data: { id: "new-file", webViewLink: "https://example.test/sheet" } };
                        },
                    },
                }),
            },
        },
        "@duckdb/node-api": {
            DuckDBInstance: class {
                static async create() {
                    db = await DuckDBInstance.create(":memory:");
                    return db;
                }
            },
        },
        dotenv: { default: { config() {} } },
    };
    const context = vm.createContext({
        URL, Buffer, fetch: respondFetch,
        process: {
            env: {
                PORT: "0", SLACK_BOT_TOKEN: "xoxb-test-bot-token", SLACK_APP_TOKEN: "xapp-test-app-token",
                TOKEN_ENCRYPTION_KEY: encodedKey,
                GOOGLE_SERVICE_ACCOUNT_KEY: JSON.stringify({ client_email: "checker@test.iam", private_key: "test-key" }),
                ...env,
            },
        },
        console: {
            log(...args) { logs.push(args.join(" ")); }, warn(...args) { warnings.push(args.join(" ")); },
            error(...args) { errors.push(args.join(" ")); },
        },
    });
    const module = new vm.SourceTextModule(source, { context });
    await module.link((specifier) => {
        const values = exports[specifier];
        return new vm.SyntheticModule(Object.keys(values), function () {
            for (const [key, value] of Object.entries(values)) this.setExport(key, value);
        }, { context });
    });
    t.after(async () => {
        await app?.stop();
        for (const client of slack.clients) client.terminate();
        await new Promise((resolve) => slack.close(resolve));
        if (httpServer?.listening) await new Promise((resolve) => httpServer.close(resolve));
        db?.closeSync();
    });
    await module.evaluate();

    const sql = async (query, ...args) => {
        const connection = await db.connect();
        try {
            return (await connection.runAndReadAll(query, args)).getRowObjects();
        } finally {
            connection.closeSync();
        }
    };
    // Delivers a slash command the way Slack does over Socket Mode and resolves with the ack
    // the app sends back, which Slack requires within 3 seconds.
    const send = async ({ text = "Test Sheet", command = "/new-sheet", userId = "U_TEST" } = {}) => {
        assert.ok(socket, "the app never connected to Slack");
        const envelopeId = crypto.randomUUID();
        const acked = new Promise((resolve, reject) => {
            const timer = globalThis.setTimeout(() => reject(new Error("no ack within 3 seconds")), 3000);
            pendingAcks.set(envelopeId, (ack) => { clearTimeout(timer); resolve(ack); });
        });
        socket.send(JSON.stringify({
            envelope_id: envelopeId,
            type: "slash_commands",
            accepts_response_payload: true,
            payload: {
                command, text, team_id: "T_TEST", user_id: userId, channel_id: "C_TEST",
                api_app_id: "A_TEST", response_url: "https://example.test/response", trigger_id: "trigger-test",
            },
        }));
        return acked;
    };
    // Delivers a modal submission the way Slack does and resolves with the ack, which can carry
    // validation errors back to the open modal.
    const sendModalInteraction = async ({ url, userId = "U_TEST", metadata = { responseUrl: "https://example.test/response" }, type = "view_submission" } = {}) => {
        assert.ok(socket, "the app never connected to Slack");
        const envelopeId = crypto.randomUUID();
        const acked = new Promise((resolve, reject) => {
            const timer = globalThis.setTimeout(() => reject(new Error("no ack within 3 seconds")), 3000);
            pendingAcks.set(envelopeId, (ack) => { clearTimeout(timer); resolve(ack); });
        });
        socket.send(JSON.stringify({
            envelope_id: envelopeId,
            type: "interactive",
            accepts_response_payload: true,
            payload: {
                type, team: { id: "T_TEST" }, user: { id: userId, team_id: "T_TEST" },
                ...(type === "block_actions" ? { actions: [{
                    type: "plain_text_input", block_id: "puzzle_url", action_id: "url", value: url,
                }] } : {}),
                api_app_id: "A_TEST", token: "unused", trigger_id: "trigger-test",
                view: {
                    id: "V_TEST", hash: "test-hash", type: "modal", callback_id: "new_sheet_modal", private_metadata: JSON.stringify(metadata),
                    state: { values: { puzzle_url: { url: { type: "plain_text_input", value: url } } } },
                },
            },
        }));
        return acked;
    };
    const submitModal = (options) => sendModalInteraction(options);
    const changePuzzleUrl = (options) => sendModalInteraction({ ...options, type: "block_actions" });
    const waitForMessages = async (count) => {
        for (let attempt = 0; attempt < 100 && messages.length < count; attempt++) {
            await setTimeout(10);
        }
        assert.equal(messages.length, count);
    };
    const storeToken = (userId, refreshToken, encryptionKey = key) => sql(
        "INSERT INTO user_tokens (slack_user_id, refresh_token) VALUES (?, ?)",
        userId, security.encryptToken(encryptionKey, refreshToken, userId),
    );
    const baseUrl = () => (httpPort ? `http://127.0.0.1:${httpPort}` : undefined);
    const callback = (params) => fetch(`${baseUrl()}/oauth2callback?${new URLSearchParams(params)}`);
    // The authorization link is the last token of the ephemeral message sent to the user.
    const authorizationState = (message) => new URL(message.text.match(/https:\/\/\S+$/)[0]).searchParams.get("state");
    return {
        send, submitModal, changePuzzleUrl, messages, errors, warnings, logs, events, state, sql, waitForMessages, forwarded, context,
        key, storeToken, callback, authorizationState, baseUrl, slack,
        get tunnel() { return tunnel; },
        get connected() { return Boolean(socket); },
    };
}

test("startup fails without a valid service account key", async (t) => {
    for (const GOOGLE_SERVICE_ACCOUNT_KEY of [undefined, "not json", "{}"]) {
        await assert.rejects(createFixture(t, { env: { GOOGLE_SERVICE_ACCOUNT_KEY } }), /GOOGLE_SERVICE_ACCOUNT_KEY must be/);
    }
});

test("the service account key can be base64-encoded", async (t) => {
    const key = JSON.stringify({ client_email: "encoded@test.iam", private_key: "test-key" });
    const fixture = await createFixture(t, { env: { GOOGLE_SERVICE_ACCOUNT_KEY: Buffer.from(key).toString("base64") } });
    await fixture.storeToken("U_TEST", "test-refresh");
    await fixture.send();
    await fixture.waitForMessages(2);
    assert.equal(fixture.state.listAuth.options.credentials.client_email, "encoded@test.iam");
});

test("the HTTP server has no command endpoint, so commands can't be forged over HTTP", async (t) => {
    const fixture = await createFixture(t);
    const forged = new URLSearchParams({
        command: "/new-sheet", text: "Forged", user_id: "U_VICTIM", response_url: "https://example.test/response",
    });
    for (const [method, path] of [["POST", "/new-sheet"], ["POST", "/slack/events"], ["POST", "/oauth2callback"], ["GET", "/"]]) {
        const response = await fetch(`${fixture.baseUrl()}${path}`, { method, ...(method === "POST" && { body: forged }) });
        assert.equal(response.status, 404, `${method} ${path}`);
    }
    await setTimeout(50);
    assert.equal(fixture.messages.length, 0);
    assert.equal(fixture.state.created, 0);
    assert.equal((await fixture.sql("SELECT * FROM oauth_states")).length, 0);
});

test("commands are acknowledged over the socket and answered through respond", async (t) => {
    const fixture = await createFixture(t);
    const ack = await fixture.send({ text: "x".repeat(101) });
    assert.ok(ack.envelope_id);
    await fixture.waitForMessages(1);
    assert.match(fixture.messages[0].text, /at most 100 characters/);
    assert.equal(fixture.messages[0].response_type, "ephemeral");
});

test("a command without a name opens a modal that carries the response URL", async (t) => {
    const fixture = await createFixture(t);
    await fixture.send({ text: " " });
    for (let attempt = 0; attempt < 100 && !fixture.state.openedViews.length; attempt++) await setTimeout(10);
    const [opened] = fixture.state.openedViews;
    assert.equal(opened.trigger_id, "trigger-test");
    const view = JSON.parse(opened.view);
    assert.equal(view.callback_id, "new_sheet_modal");
    assert.equal(view.blocks[0].block_id, "puzzle_url");
    assert.equal(JSON.parse(view.private_metadata).responseUrl, "https://example.test/response");
    assert.match(view.blocks[1].text.text, /Enter a puzzle URL/);
    assert.equal(fixture.messages.length, 0);
});

test("submitting a puzzle URL creates a sheet named after the last path segment", async (t) => {
    const fixture = await createFixture(t);
    await fixture.storeToken("U_TEST", "test-refresh");
    await fixture.submitModal({ url: " https://puzzles.mit.edu/2026/hunt/puzzles/lights_down_mode/?a=1 " });
    await fixture.waitForMessages(2);
    assert.equal(fixture.state.createdName, "lights_down_mode");
    assert.match(fixture.messages[1].text, /New sheet created \*lights_down_mode\*/);
    assert.equal(fixture.messages[1].response_type, "in_channel");
    assert.equal(fixture.state.sheetUpdates.length, 0);
});

test("a puzzle URL after the command opens the modal prefilled instead of creating a sheet", async (t) => {
    const fixture = await createFixture(t);
    await fixture.storeToken("U_TEST", "test-refresh");
    const url = "https://puzzles.mit.edu/2026/hunt/puzzles/lights_down_mode/";
    await fixture.send({ text: `<${url}|label>` });
    for (let attempt = 0; attempt < 100 && !fixture.state.openedViews.length; attempt++) await setTimeout(10);
    const view = JSON.parse(fixture.state.openedViews[0].view);
    assert.equal(view.blocks[0].element.initial_value, url);
    assert.equal(view.blocks[1].text.text, "Sheet name\nlights_down_mode");
    assert.equal(JSON.parse(view.private_metadata).responseUrl, "https://example.test/response");
    await setTimeout(50);
    assert.equal(fixture.state.created, 0);
    assert.equal(fixture.messages.length, 0);
});

test("editing the puzzle URL updates the preview using the submission parser without creating a sheet", async (t) => {
    const fixture = await createFixture(t);
    for (const [url, expected] of [
        ["https://example.com/puzzles/Some%20Puzzle/?a=1", "Some Puzzle"],
        ["https://example.com/", "The URL has no puzzle name in its path."],
        ["", "Enter a puzzle URL to preview the sheet name."],
    ]) {
        const count = fixture.state.updatedViews.length;
        await fixture.changePuzzleUrl({ url });
        for (let attempt = 0; attempt < 100 && fixture.state.updatedViews.length === count; attempt++) await setTimeout(10);
        const update = fixture.state.updatedViews[count];
        assert.equal(update.view_id, "V_TEST");
        assert.equal(update.hash, "test-hash");
        const view = JSON.parse(update.view);
        assert.equal(view.blocks[1].text.text, `Sheet name\n${expected}`);
        assert.equal(JSON.parse(view.private_metadata).responseUrl, "https://example.test/response");
        assert.equal(view.blocks[0].block_id, "puzzle_url");
        assert.equal(view.blocks[0].element.action_id, "url");
        assert.equal(view.blocks[0].dispatch_action, true);
    }
    assert.equal(fixture.state.created, 0);
    await fixture.storeToken("U_TEST", "test-refresh");
    await fixture.submitModal({ url: "https://example.com/puzzles/Some%20Puzzle/?a=1" });
    await fixture.waitForMessages(2);
    assert.equal(fixture.state.createdName, "Some Puzzle");
});

test("a failed preview update is logged", async (t) => {
    const fixture = await createFixture(t);
    fixture.state.viewUpdateError = "hash_conflict";
    await fixture.changePuzzleUrl({ url: "https://example.com/puzzle" });
    for (let attempt = 0; attempt < 100 && !fixture.errors.length; attempt++) await setTimeout(10);
    assert.match(fixture.errors.join("\n"), /Error updating the sheet name preview/);
    assert.equal(fixture.state.created, 0);
});

test("invalid puzzle URLs are rejected in the modal without creating anything", async (t) => {
    const fixture = await createFixture(t);
    await fixture.storeToken("U_TEST", "test-refresh");
    for (const url of ["lights_down_mode", "ftp://example.com/a", "https://puzzles.mit.edu/", "https://example.com/" + "x".repeat(101)]) {
        const ack = await fixture.submitModal({ url });
        assert.equal(ack.payload.response_action, "errors", url);
        assert.ok(ack.payload.errors.puzzle_url, url);
    }
    await setTimeout(50);
    assert.equal(fixture.messages.length, 0);
    assert.equal(fixture.state.created, 0);
});

test("ADD_URL_TO_SHEET writes the pasted URL to the first row of the new sheet", async (t) => {
    const fixture = await createFixture(t, { env: { ADD_URL_TO_SHEET: "true" } });
    await fixture.storeToken("U_TEST", "test-refresh");
    const url = "https://puzzles.mit.edu/2026/hunt/puzzles/lights_down_mode/";
    await fixture.submitModal({ url });
    await fixture.waitForMessages(2);
    const [update] = fixture.state.sheetUpdates;
    assert.equal(update.spreadsheetId, "new-file");
    assert.equal(update.range, "A1");
    assert.deepEqual(JSON.parse(JSON.stringify(update.requestBody.values)), [[url]]);
    assert.doesNotMatch(fixture.messages[1].text, /couldn't be added/);
});

test("a failed URL write still reports the created sheet, with a warning", async (t) => {
    const fixture = await createFixture(t, { env: { ADD_URL_TO_SHEET: "true" } });
    await fixture.storeToken("U_TEST", "test-refresh");
    fixture.state.sheetError = new Error("Sheets API has not been used");
    await fixture.submitModal({ url: "https://puzzles.mit.edu/2026/hunt/puzzles/lights_down_mode/" });
    await fixture.waitForMessages(2);
    assert.match(fixture.messages[1].text, /New sheet created/);
    assert.match(fixture.messages[1].text, /couldn't be added to its first row/);
    assert.match(fixture.errors.at(-1), /Error adding the puzzle URL/);
});
test("first authorization completes through a random one-time state with PKCE", async (t) => {
    const fixture = await createFixture(t);
    await fixture.send();
    await fixture.waitForMessages(2);
    assert.match(fixture.messages[1].text, /Please authorize/);
    const oauthState = fixture.authorizationState(fixture.messages[1]);
    assert.match(oauthState, /^[A-Za-z0-9_-]{43}$/);
    assert.notEqual(oauthState, "U_TEST");
    assert.equal(fixture.state.authOptions.code_challenge_method, "S256");
    assert.equal(fixture.state.authOptions.code_challenge, "test-challenge");
    assert.equal(fixture.state.redirectUri, `${fixture.baseUrl()}/oauth2callback`);

    const pending = await fixture.sql("SELECT * FROM oauth_states");
    assert.equal(pending.length, 1);
    assert.equal(pending[0].state_hash, security.hashOAuthState(oauthState));
    assert.ok(!JSON.stringify(pending, (_key, value) => typeof value === "bigint" ? String(value) : value).includes(oauthState));

    const response = await fixture.callback({ code: "test-code", state: oauthState });
    assert.equal(response.status, 200);
    assert.match(response.headers.get("content-type"), /^text\/plain; charset=utf-8/);
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(response.headers.get("x-content-type-options"), "nosniff");
    assert.match(await response.text(), /Authorization successful/);
    assert.deepEqual({ ...fixture.state.tokenRequest }, { code: "test-code", codeVerifier: "test-verifier" });
    const [stored] = await fixture.sql("SELECT * FROM user_tokens WHERE slack_user_id = 'U_TEST'");
    assert.equal(security.decryptToken(fixture.key, stored.refresh_token, "U_TEST"), "test-refresh");
    assert.equal((await fixture.sql("SELECT * FROM oauth_states")).length, 0);
});

test("the callback rejects forged, replayed, expired, and malformed states", async (t) => {
    const fixture = await createFixture(t);
    await fixture.send();
    await fixture.waitForMessages(2);
    const oauthState = fixture.authorizationState(fixture.messages[1]);

    // A Slack user ID is no longer accepted as state, so tokens can't be bound to someone else's ID.
    assert.equal((await fixture.callback({ code: "test-code", state: "U_TEST" })).status, 400);
    assert.equal((await fixture.callback({ code: "test-code" })).status, 400);
    assert.equal((await fixture.callback({ code: "test-code", state: "x".repeat(500) })).status, 400);
    assert.equal((await fixture.callback({ code: "test-code", state: ["a", "b"] })).status, 400);
    assert.equal(fixture.state.tokenRequest, undefined);

    assert.equal((await fixture.callback({ code: "test-code", state: oauthState })).status, 200);
    assert.equal((await fixture.callback({ code: "test-code", state: oauthState })).status, 400);

    const expired = security.createOAuthState();
    await fixture.sql("INSERT INTO oauth_states VALUES (?, 'U_TEST', 'test-verifier', ?)", expired.stateHash, Date.now() - 1000);
    const response = await fixture.callback({ code: "test-code", state: expired.state });
    assert.equal(response.status, 400);
    assert.match(await response.text(), /invalid or has expired/);
    assert.equal((await fixture.sql("SELECT * FROM user_tokens")).length, 1);
});

test("a user has one pending authorization, and denied or incomplete grants store nothing", async (t) => {
    const fixture = await createFixture(t);
    await fixture.send();
    await fixture.waitForMessages(2);
    await fixture.send();
    await fixture.waitForMessages(4);
    const [first, second] = [1, 3].map(index => fixture.authorizationState(fixture.messages[index]));
    assert.equal((await fixture.sql("SELECT * FROM oauth_states")).length, 1);
    assert.equal((await fixture.callback({ code: "test-code", state: first })).status, 400);

    const denied = await fixture.callback({ error: "access_denied", state: second });
    assert.equal(denied.status, 400);
    assert.match(await denied.text(), /not granted/);
    assert.equal((await fixture.callback({ code: "test-code", state: second })).status, 400);

    await fixture.send();
    await fixture.waitForMessages(6);
    fixture.state.tokens = { access_token: "test-access" };
    const third = fixture.authorizationState(fixture.messages[5]);
    const noRefresh = await fixture.callback({ code: "test-code", state: third });
    assert.equal(noRefresh.status, 400);
    assert.match(await noRefresh.text(), /offline access/);
    assert.equal((await fixture.sql("SELECT * FROM user_tokens")).length, 0);
});

test("Google refresh tokens are encrypted at rest and nothing else is stored", async (t) => {
    const fixture = await createFixture(t);
    await fixture.send();
    await fixture.waitForMessages(2);
    await fixture.callback({ code: "test-code", state: fixture.authorizationState(fixture.messages[1]) });
    const [row] = await fixture.sql("SELECT * FROM user_tokens");
    assert.deepEqual(Object.keys(row).sort(), ["refresh_token", "slack_user_id"]);
    assert.match(row.refresh_token, /^v1:/);
    assert.ok(!row.refresh_token.includes("test-refresh"));
    assert.ok(!row.refresh_token.includes("test-access"));
});

test("undecryptable stored tokens trigger reauthorization without being deleted", async (t) => {
    const fixture = await createFixture(t);
    await fixture.storeToken("U_TEST", "test-refresh", security.loadEncryptionKey(crypto.randomBytes(32).toString("base64")));
    await fixture.send();
    await fixture.waitForMessages(2);
    assert.match(fixture.messages[1].text, /Please authorize/);
    assert.equal(fixture.state.created, 0);
    assert.match(fixture.warnings[0], /could not be decrypted/);
    assert.equal((await fixture.sql("SELECT * FROM user_tokens")).length, 1);
    await fixture.callback({ code: "test-code", state: fixture.authorizationState(fixture.messages[1]) });
    const [row] = await fixture.sql("SELECT * FROM user_tokens");
    assert.equal(security.decryptToken(fixture.key, row.refresh_token, "U_TEST"), "test-refresh");
});

test("stored Google authorization creates a sheet and posts an in-channel reply", async (t) => {
    const fixture = await createFixture(t);
    await fixture.storeToken("U_TEST", "test-refresh");
    await fixture.send();
    await fixture.waitForMessages(2);
    assert.equal(fixture.state.created, 1);
    assert.deepEqual({ ...fixture.state.credentials }, { refresh_token: "test-refresh" });
    assert.equal(fixture.messages[1].response_type, "in_channel");
    assert.match(fixture.messages[1].text, /https:\/\/example.test\/sheet/);
});

test("sheet names are escaped for Drive queries and Slack, and invalid names are rejected", async (t) => {
    const fixture = await createFixture(t);
    await fixture.storeToken("U_TEST", "test-refresh");
    await fixture.send({ text: "Bob's <!channel> & \\ co" });
    await fixture.waitForMessages(2);
    assert.match(fixture.state.listQuery, /name='Bob\\'s <!channel> & \\\\ co'/);
    assert.equal(fixture.state.createdName, "Bob's <!channel> & \\ co");
    assert.ok(fixture.messages.every(message => !message.text.includes("<!channel>")));
    assert.match(fixture.messages[1].text, /Bob's &lt;!channel&gt; &amp; \\ co/);

    await fixture.send({ text: "x".repeat(101) });
    await fixture.send({ text: "bad\u0007name" });
    await fixture.waitForMessages(4);
    assert.ok(fixture.messages.slice(2).every(message => /at most 100 characters/.test(message.text)));
    assert.equal(fixture.state.created, 1);
});

test("unexpected failures are logged but not echoed to Slack", async (t) => {
    const fixture = await createFixture(t);
    await fixture.storeToken("U_TEST", "test-refresh");
    fixture.state.createError = new Error("internal detail: token abc");
    await fixture.send();
    await fixture.waitForMessages(2);
    assert.match(fixture.messages[1].text, /Error creating sheet/);
    assert.ok(!fixture.messages[1].text.includes("internal detail"));
    assert.ok(fixture.errors.some(error => error.includes("internal detail")));
});

test("commands and HTTP requests are logged without command text, query strings, or secrets", async (t) => {
    const fixture = await createFixture(t);
    const requestLogs = () => fixture.logs.filter(line => line.startsWith('{"request"')).map(line => JSON.parse(line));
    const waitForLog = async (request, status) => {
        for (let attempt = 0; attempt < 100; attempt++) {
            const found = requestLogs().find(entry => entry.request === request && entry.status === status);
            if (found) return found;
            await setTimeout(10);
        }
        assert.fail(`no log line for ${request} -> ${status}; saw ${JSON.stringify(requestLogs())}`);
    };

    // A Slack command is logged by name only, never its text.
    await fixture.send({ text: "Distinctive Sheet Name" });
    await fixture.waitForMessages(2);
    assert.ok(fixture.logs.includes('{"slackCommand":"/new-sheet"}'), JSON.stringify(fixture.logs));

    // HTTP requests are logged by method, path, and status, so a wrong path is visible.
    assert.equal((await fetch(`${fixture.baseUrl()}/new-sheet`, { method: "POST", body: "a=b" })).status, 404);
    assert.equal(typeof (await waitForLog("POST /new-sheet", 404)).ms, "number");

    // OAuth callbacks are logged by path only.
    await fixture.callback({ code: "SECRET-CODE", state: "SECRET-STATE" });
    await waitForLog("GET /oauth2callback", 400);

    const everything = fixture.logs.join("\n");
    for (const secret of ["SECRET-CODE", "SECRET-STATE", "Distinctive Sheet Name", "xoxb-test-bot-token", "xapp-test-app-token"]) {
        assert.ok(!everything.includes(secret), `logs leaked ${secret}`);
    }
});

test("a malformed request target gets a 400 instead of crashing the handler", async (t) => {
    const fixture = await createFixture(t);
    const status = await new Promise((resolve, reject) => {
        const req = httpRequest({ host: "127.0.0.1", port: new URL(fixture.baseUrl()).port, path: "//[", method: "GET" },
            (res) => { res.resume(); resolve(res.statusCode); });
        req.on("error", reject);
        req.end();
    });
    assert.equal(status, 400);
    assert.equal((await fixture.callback({})).status, 400);
});

test("startup fails without a valid token encryption key", async (t) => {
    await assert.rejects(createFixture(t, { env: { TOKEN_ENCRYPTION_KEY: "" } }), /TOKEN_ENCRYPTION_KEY/);
    await assert.rejects(createFixture(t, { env: { TOKEN_ENCRYPTION_KEY: "too-short" } }), /TOKEN_ENCRYPTION_KEY/);
});

test("startup fails clearly when Slack tokens are missing or the wrong kind", async (t) => {
    await assert.rejects(createFixture(t, { env: { SLACK_APP_TOKEN: "" } }), /SLACK_BOT_TOKEN and SLACK_APP_TOKEN must be configured/);
    await assert.rejects(createFixture(t, { env: { SLACK_BOT_TOKEN: "" } }), /SLACK_BOT_TOKEN and SLACK_APP_TOKEN must be configured/);
    // Using the bot token where the app-level token belongs is the likely mistake; the value is not echoed.
    await assert.rejects(createFixture(t, { env: { SLACK_APP_TOKEN: "xoxb-looks-like-a-bot-token" } }), (error) => {
        assert.match(error.message, /app-level token \(it starts with xapp-\)/);
        assert.ok(!error.message.includes("looks-like-a-bot-token"));
        return true;
    });
});

test("PUBLIC_URL is used for the Google redirect and no ngrok tunnel is started", async (t) => {
    const fixture = await createFixture(t, { env: { PUBLIC_URL: " https://slack-sheets.sipb.cloud/ " } });
    assert.equal(fixture.forwarded, false);
    assert.equal(fixture.connected, true);
    await fixture.send();
    await fixture.waitForMessages(2);
    assert.equal(fixture.state.redirectUri, "https://slack-sheets.sipb.cloud/oauth2callback");
    const response = await fixture.callback({ code: "test-code", state: fixture.authorizationState(fixture.messages[1]) });
    assert.equal(response.status, 200);
    assert.equal(fixture.state.redirectUri, "https://slack-sheets.sipb.cloud/oauth2callback");
});

test("PUBLIC_URL must be an https origin, or a local http one", async (t) => {
    for (const invalid of ["not a url", "http://example.com", "ftp://example.com", "https://example.com/app",
        "https://example.com/?x=1", "https://example.com/#x", "https://user:pw@example.com"]) {
        await assert.rejects(createFixture(t, { env: { PUBLIC_URL: invalid } }), /PUBLIC_URL must be an https URL/, invalid);
    }
    const fixture = await createFixture(t, { env: { PUBLIC_URL: "http://localhost:3000" } });
    await fixture.send();
    await fixture.waitForMessages(2);
    assert.equal(fixture.state.redirectUri, "http://localhost:3000/oauth2callback");
});

test("the public URL is ready before the app connects to Slack, so no command can arrive without it", async (t) => {
    const fixture = await createFixture(t);
    assert.deepEqual(fixture.events, ["http-listening", "tunnel", "slack-connected"]);
    await fixture.send();
    await fixture.waitForMessages(2);
    assert.equal(fixture.state.redirectUri, fixture.tunnel.url + "/oauth2callback");
});

test("without PUBLIC_URL, a failed ngrok tunnel stops the app before it connects to Slack", async (t) => {
    const fixture = await createFixture(t, { tunnelFails: true });
    assert.equal(fixture.forwarded, true);
    assert.equal(fixture.connected, false);
    assert.equal(fixture.context.process.exitCode, 1);
    assert.match(fixture.errors.at(-1), /Failed to start ngrok tunnel \(set PUBLIC_URL, or NGROK_AUTHTOKEN for local development\): tunnel unavailable/);
    await assert.rejects(fetch(`${fixture.baseUrl()}/oauth2callback`));
});

test("an existing sheet produces an ephemeral warning without creating another", async (t) => {
    const fixture = await createFixture(t);
    await fixture.storeToken("U_TEST", "test-refresh");
    fixture.state.files = [{ id: "existing" }];
    await fixture.send();
    await fixture.waitForMessages(2);
    assert.equal(fixture.state.created, 0);
    assert.match(fixture.messages[1].text, /already exists/);
    assert.equal(fixture.messages[1].response_type, "ephemeral");
});

test("duplicates are checked as the service account, ignoring trashed sheets", async (t) => {
    const fixture = await createFixture(t);
    await fixture.storeToken("U_TEST", "test-refresh");
    await fixture.send();
    await fixture.waitForMessages(2);
    assert.match(fixture.state.listQuery, / and trashed=false$/);
    assert.equal(fixture.state.listAuth.options.credentials.client_email, "checker@test.iam");
    assert.deepEqual([...fixture.state.listAuth.options.scopes], ["https://www.googleapis.com/auth/drive.metadata.readonly"]);
    assert.equal(fixture.state.created, 1);
});

test("a simultaneous request for the same name doesn't create a second sheet", async (t) => {
    const fixture = await createFixture(t);
    await fixture.storeToken("U_TEST", "test-refresh");
    await fixture.storeToken("U_OTHER", "other-refresh");
    let release;
    fixture.state.listGate = new Promise((resolve) => { release = resolve; });
    await fixture.send({ text: "Same Name" });
    await fixture.waitForMessages(1);
    await fixture.send({ text: "same name", userId: "U_OTHER" });
    await fixture.waitForMessages(3);
    assert.match(fixture.messages[2].text, /already exists/);
    release();
    await fixture.waitForMessages(4);
    assert.equal(fixture.state.created, 1);
});

test("invalid Google grants request reauthorization without deleting other users", async (t) => {
    const fixture = await createFixture(t);
    await fixture.storeToken("U_TEST", "test-refresh");
    await fixture.storeToken("U_OTHER", "other-refresh");
    fixture.state.refreshError = Object.assign(new Error("invalid_grant"), {
        response: { data: { error: "invalid_grant" } },
    });
    await fixture.send();
    await fixture.waitForMessages(2);
    assert.match(fixture.messages[1].text, /authorize again/);
    const users = await fixture.sql("SELECT slack_user_id FROM user_tokens");
    assert.equal(users.length, 1);
    assert.equal(users[0].slack_user_id, "U_OTHER");
    assert.equal(fixture.state.created, 0);
});

test("invalid bot tokens fail startup before opening the server, tunnel, or Slack connection", async (t) => {
    const fixture = await createFixture(t, { validBotToken: false });
    assert.equal(fixture.baseUrl(), undefined);
    assert.equal(fixture.forwarded, false);
    assert.equal(fixture.connected, false);
    assert.equal(fixture.context.process.exitCode, 1);
    assert.match(fixture.errors[0], /Failed to start Slack app/);
});

test("an invalid app-level token fails startup and cleans up the server and tunnel", async (t) => {
    const fixture = await createFixture(t, { validAppToken: false });
    assert.equal(fixture.connected, false);
    assert.equal(fixture.context.process.exitCode, 1);
    assert.match(fixture.errors.at(-1), /Failed to start Slack app: .*invalid_auth/);
    assert.equal(fixture.tunnel.closed, true);
    await assert.rejects(fetch(`${fixture.baseUrl()}/oauth2callback`));
});

test("Google client exchanges and refreshes tokens and sends Drive requests", async (t) => {
    const requests = [];
    let rejectRefresh = false;
    const server = createServer(async (req, res) => {
        let body = "";
        for await (const chunk of req) body += chunk;
        const url = new URL(req.url, "http://localhost");
        requests.push({ method: req.method, url, body, authorization: req.headers.authorization });
        res.setHeader("Content-Type", "application/json");
        if (url.pathname === "/token") {
            const grant = new URLSearchParams(body).get("grant_type");
            if (grant === "refresh_token" && rejectRefresh) {
                res.writeHead(400).end(JSON.stringify({ error: "invalid_grant" }));
            } else {
                res.end(JSON.stringify({ access_token: "test-access", refresh_token: "test-refresh", expires_in: 3600 }));
            }
        } else if (req.method === "GET") {
            res.end(JSON.stringify({ files: [] }));
        } else {
            res.end(JSON.stringify({ id: "test-sheet", webViewLink: "https://example.test/sheet" }));
        }
    });
    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
    t.after(() => new Promise((resolve, reject) => server.close(err => err ? reject(err) : resolve())));
    const origin = `http://127.0.0.1:${server.address().port}`;
    const auth = new google.auth.OAuth2({
        clientId: "test-client",
        clientSecret: "test-secret",
        redirectUri: "https://example.test/oauth2callback",
        endpoints: { oauth2TokenUrl: `${origin}/token` },
    });
    const { codeVerifier, codeChallenge } = await auth.generateCodeVerifierAsync();
    const authUrl = new URL(auth.generateAuthUrl({
        access_type: "offline", prompt: "consent", scope: ["https://www.googleapis.com/auth/drive.file"],
        state: "test-state", code_challenge_method: "S256", code_challenge: codeChallenge,
    }));
    assert.equal(authUrl.searchParams.get("code_challenge_method"), "S256");
    assert.equal(authUrl.searchParams.get("code_challenge"), codeChallenge);
    assert.equal(authUrl.searchParams.get("state"), "test-state");
    assert.equal(crypto.createHash("sha256").update(codeVerifier).digest("base64url"), codeChallenge);
    const { tokens } = await auth.getToken({ code: "test-code", codeVerifier });
    const exchange = new URLSearchParams(requests.find(request => request.url.pathname === "/token").body);
    assert.equal(exchange.get("code"), "test-code");
    assert.equal(exchange.get("code_verifier"), codeVerifier);
    assert.equal(tokens.refresh_token, "test-refresh");
    auth.setCredentials({ ...tokens, expiry_date: 0 });
    assert.equal((await auth.getAccessToken()).token, "test-access");
    const drive = google.drive({ version: "v3", auth, rootUrl: origin });
    assert.deepEqual((await drive.files.list({ q: "'folder' in parents", fields: "files(id, name)" })).data.files, []);
    assert.equal((await drive.files.create({
        resource: { name: "Test", mimeType: "application/vnd.google-apps.spreadsheet", parents: ["folder"] },
        fields: "id, name, webViewLink",
    })).data.id, "test-sheet");
    const create = requests.find(request => request.method === "POST" && request.url.pathname === "/drive/v3/files");
    assert.equal(JSON.parse(create.body).name, "Test");
    assert.equal(create.authorization, "Bearer test-access");
    rejectRefresh = true;
    auth.setCredentials({ refresh_token: "test-refresh", expiry_date: 0 });
    await assert.rejects(auth.getAccessToken(), err => err.response?.data?.error === "invalid_grant");
});
