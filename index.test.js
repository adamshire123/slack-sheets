import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { setTimeout } from "node:timers/promises";
import { test } from "node:test";
import vm from "node:vm";
import { App, ExpressReceiver } from "@slack/bolt";
import { DuckDBInstance } from "@duckdb/node-api";
import { google } from "googleapis";
import * as security from "./security.js";

const source = await readFile(new URL("./index.js", import.meta.url), "utf8");
const signingSecret = "test-signing-secret";

async function createFixture(t, { validBotToken = true, env = {}, tunnelFails = false } = {}) {
    const messages = [];
    const errors = [];
    const warnings = [];
    const logs = [];
    const encodedKey = crypto.randomBytes(32).toString("base64");
    const key = security.loadEncryptionKey(encodedKey);
    const state = {
        refreshError: undefined, files: [], created: 0, authOptions: undefined, credentials: undefined,
        tokenRequest: undefined, tokens: undefined, listQuery: undefined, createdName: undefined, createError: undefined,
    };
    let app;
    let db;
    let baseUrl;
    let forwarded = false;
    const logger = {
        setLevel() {}, getLevel() { return "error"; }, setName() {},
        debug() {}, info() {}, warn() {}, error() {},
    };

    class TestApp extends App {
        constructor(options) {
            super({
                ...options,
                logger,
                clientOptions: {
                    fetch: async (url, options) => {
                        if (String(url).endsWith("/auth.test")) {
                            return new Response(JSON.stringify(validBotToken
                                ? { ok: true, bot_id: "B_TEST", user_id: "U_BOT" }
                                : { ok: false, error: "invalid_auth" }), {
                                headers: { "Content-Type": "application/json" },
                            });
                        }
                        assert.equal(String(url), "https://example.test/response");
                        messages.push(JSON.parse(options.body));
                        return new Response("ok");
                    },
                },
            });
            app = this;
        }
        async start(port) {
            assert.equal(port, 0);
            const server = await super.start({ port, host: "127.0.0.1" });
            baseUrl = `http://127.0.0.1:${server.address().port}`;
            return server;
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
    const exports = {
        "./security.js": security,
        "@slack/bolt": { App: TestApp, ExpressReceiver },
        "@ngrok/express": {
            forward: async (port) => {
                assert.equal(port, 0);
                forwarded = true;
                if (tunnelFails) throw new Error("tunnel unavailable");
                return { url: baseUrl };
            },
        },
        googleapis: {
            google: {
                auth: { OAuth2 },
                drive: () => ({
                    files: {
                        list: async ({ q }) => {
                            state.listQuery = q;
                            return { data: { files: state.files } };
                        },
                        create: async ({ resource }) => {
                            if (state.createError) throw state.createError;
                            state.created++;
                            state.createdName = resource.name;
                            return { data: { webViewLink: "https://example.test/sheet" } };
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
        URL,
        process: {
            env: {
                PORT: "0", SLACK_BOT_TOKEN: "test-bot-token", SLACK_SIGNING_SECRET: signingSecret,
                TOKEN_ENCRYPTION_KEY: encodedKey, ...env,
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
        if (baseUrl) await app.stop();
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
    const send = async ({ text = "Test Sheet", signature, timestamp = String(Math.floor(Date.now() / 1000)) } = {}) => {
        const body = new URLSearchParams({
            command: "/new-sheet", team_id: "T_TEST", user_id: "U_TEST",
            channel_id: "C_TEST", text, response_url: "https://example.test/response",
        }).toString();
        const signed = "v0=" + crypto.createHmac("sha256", signingSecret)
            .update(`v0:${timestamp}:${body}`).digest("hex");
        return fetch(`${baseUrl}/new-sheet`, {
            method: "POST",
            headers: {
                "Content-Type": "application/x-www-form-urlencoded",
                "X-Slack-Request-Timestamp": timestamp,
                "X-Slack-Signature": signature ?? signed,
            },
            body,
        });
    };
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
    const callback = (params) => fetch(`${baseUrl}/oauth2callback?${new URLSearchParams(params)}`);
    // The authorization link is the last token of the ephemeral message sent to the user.
    const authorizationState = (message) => new URL(message.text.match(/https:\/\/\S+$/)[0]).searchParams.get("state");
    return {
        send, messages, errors, warnings, logs, state, sql, waitForMessages, baseUrl, forwarded, context,
        key, storeToken, callback, authorizationState,
    };
}

test("Bolt rejects forged and stale requests before command processing", async (t) => {
    const fixture = await createFixture(t);
    assert.equal((await fixture.send({ signature: `v0=${"0".repeat(64)}` })).status, 401);
    assert.equal((await fixture.send({ timestamp: String(Math.floor(Date.now() / 1000) - 600) })).status, 401);
    assert.equal(fixture.messages.length, 0);
    assert.equal(fixture.state.created, 0);
});

test("Bolt acknowledges commands and sends the usage hint through respond", async (t) => {
    const fixture = await createFixture(t);
    assert.equal((await fixture.send({ text: " " })).status, 200);
    await fixture.waitForMessages(1);
    assert.match(fixture.messages[0].text, /must provide a sheet name/);
    assert.equal(fixture.messages[0].response_type, "ephemeral");
});

test("first authorization completes through a random one-time state with PKCE", async (t) => {
    const fixture = await createFixture(t);
    assert.equal((await fixture.send()).status, 200);
    await fixture.waitForMessages(2);
    assert.match(fixture.messages[1].text, /Please authorize/);
    const oauthState = fixture.authorizationState(fixture.messages[1]);
    assert.match(oauthState, /^[A-Za-z0-9_-]{43}$/);
    assert.notEqual(oauthState, "U_TEST");
    assert.equal(fixture.state.authOptions.code_challenge_method, "S256");
    assert.equal(fixture.state.authOptions.code_challenge, "test-challenge");
    assert.equal(fixture.state.redirectUri, `${fixture.baseUrl}/oauth2callback`);

    const pending = await fixture.sql("SELECT * FROM oauth_states");
    assert.equal(pending.length, 1);
    assert.equal(pending[0].state_hash, security.hashOAuthState(oauthState));
    assert.ok(!JSON.stringify(pending, (_key, value) => typeof value === "bigint" ? String(value) : value).includes(oauthState));

    const response = await fixture.callback({ code: "test-code", state: oauthState });
    assert.equal(response.status, 200);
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
    assert.equal((await fixture.send()).status, 200);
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

test("each request is logged with its path and status, without query strings or secrets", async (t) => {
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

    assert.equal((await fixture.send({ text: " " })).status, 200);
    const signed = await waitForLog("POST /new-sheet", 200);
    assert.equal(signed.slackHeaders, true);
    assert.equal(typeof signed.ms, "number");

    // A request with no Slack headers is visible and distinguishable from a real Slack request.
    const bare = await fetch(`${fixture.baseUrl}/new-sheet`, { method: "POST", headers: { "User-Agent": "probe-agent" }, body: "a=b" });
    assert.equal(bare.status, 401);
    const unsigned = await waitForLog("POST /new-sheet", 401);
    assert.equal(unsigned.slackHeaders, false);
    assert.equal(unsigned.userAgent, "probe-agent");

    // A wrong path, which Express answers silently, is now visible too.
    assert.equal((await fetch(`${fixture.baseUrl}/slack/events`, { method: "POST", body: "a=b" })).status, 404);
    await waitForLog("POST /slack/events", 404);

    // OAuth callbacks are logged by path only.
    await fixture.callback({ code: "SECRET-CODE", state: "SECRET-STATE" });
    await waitForLog("GET /oauth2callback", 400);

    const everything = fixture.logs.join("\n");
    for (const secret of ["SECRET-CODE", "SECRET-STATE", "v0=", "test-signing-secret", "test-bot-token"]) {
        assert.ok(!everything.includes(secret), `logs leaked ${secret}`);
    }
});

test("startup fails without a valid token encryption key", async (t) => {
    await assert.rejects(createFixture(t, { env: { TOKEN_ENCRYPTION_KEY: "" } }), /TOKEN_ENCRYPTION_KEY/);
    await assert.rejects(createFixture(t, { env: { TOKEN_ENCRYPTION_KEY: "too-short" } }), /TOKEN_ENCRYPTION_KEY/);
});

test("PUBLIC_URL is used for the Google redirect and no ngrok tunnel is started", async (t) => {
    const fixture = await createFixture(t, { env: { PUBLIC_URL: " https://slack-sheets.sipb.cloud/ " } });
    assert.equal(fixture.forwarded, false);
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

test("without PUBLIC_URL, a failed ngrok tunnel stops the app instead of leaving it half-working", async (t) => {
    const fixture = await createFixture(t, { tunnelFails: true });
    assert.equal(fixture.forwarded, true);
    assert.equal(fixture.context.process.exitCode, 1);
    assert.match(fixture.errors.at(-1), /Failed to start ngrok tunnel: tunnel unavailable\. Set PUBLIC_URL/);
    await assert.rejects(fetch(`${fixture.baseUrl}/oauth2callback`));
});

test("an existing sheet produces an ephemeral warning without creating another", async (t) => {
    const fixture = await createFixture(t);
    await fixture.storeToken("U_TEST", "test-refresh");
    fixture.state.files = [{ id: "existing" }];
    assert.equal((await fixture.send()).status, 200);
    await fixture.waitForMessages(2);
    assert.equal(fixture.state.created, 0);
    assert.match(fixture.messages[1].text, /already exists/);
    assert.equal(fixture.messages[1].response_type, "ephemeral");
});

test("invalid Google grants request reauthorization without deleting other users", async (t) => {
    const fixture = await createFixture(t);
    await fixture.storeToken("U_TEST", "test-refresh");
    await fixture.storeToken("U_OTHER", "other-refresh");
    fixture.state.refreshError = Object.assign(new Error("invalid_grant"), {
        response: { data: { error: "invalid_grant" } },
    });
    assert.equal((await fixture.send()).status, 200);
    await fixture.waitForMessages(2);
    assert.match(fixture.messages[1].text, /authorize again/);
    const users = await fixture.sql("SELECT slack_user_id FROM user_tokens");
    assert.equal(users.length, 1);
    assert.equal(users[0].slack_user_id, "U_OTHER");
    assert.equal(fixture.state.created, 0);
});

test("invalid bot tokens fail startup before opening the server or tunnel", async (t) => {
    const fixture = await createFixture(t, { validBotToken: false });
    assert.equal(fixture.baseUrl, undefined);
    assert.equal(fixture.forwarded, false);
    assert.equal(fixture.context.process.exitCode, 1);
    assert.match(fixture.errors[0], /Failed to start Slack app/);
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
