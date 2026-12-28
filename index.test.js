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

const source = await readFile(new URL("./index.js", import.meta.url), "utf8");
const signingSecret = "test-signing-secret";

async function createFixture(t, { validBotToken = true } = {}) {
    const messages = [];
    const errors = [];
    const state = { refreshError: undefined, files: [], created: 0, authOptions: undefined, credentials: undefined };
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
    }
    class OAuth2 {
        constructor({ redirectUri }) {
            assert.equal(redirectUri, `${baseUrl}/oauth2callback`);
        }
        generateAuthUrl(options) {
            state.authOptions = options;
            return "https://accounts.google.com/test";
        }
        setCredentials(credentials) { state.credentials = credentials; }
        async getAccessToken() {
            if (state.refreshError) throw state.refreshError;
            return { token: "test-access" };
        }
        async getToken() {
            return { tokens: { access_token: "test-access", refresh_token: "test-refresh", expiry_date: 100 } };
        }
    }
    const exports = {
        "@slack/bolt": { App: TestApp, ExpressReceiver },
        "@ngrok/express": {
            forward: async (port) => {
                assert.equal(port, 0);
                forwarded = true;
                return { url: baseUrl };
            },
        },
        googleapis: {
            google: {
                auth: { OAuth2 },
                drive: () => ({
                    files: {
                        list: async () => ({ data: { files: state.files } }),
                        create: async () => {
                            state.created++;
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
        process: { env: { PORT: "0", SLACK_BOT_TOKEN: "test-bot-token", SLACK_SIGNING_SECRET: signingSecret } },
        console: {
            log() {}, warn() {},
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
        db.closeSync();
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
    return { send, messages, errors, state, sql, waitForMessages, baseUrl, forwarded, context };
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

test("first authorization and the Google callback work on the Bolt receiver", async (t) => {
    const fixture = await createFixture(t);
    assert.equal((await fixture.send()).status, 200);
    await fixture.waitForMessages(2);
    assert.match(fixture.messages[1].text, /Please authorize/);
    assert.equal(fixture.state.authOptions.state, "U_TEST");
    const callback = await fetch(`${fixture.baseUrl}/oauth2callback?code=test-code&state=U_TEST`);
    assert.equal(callback.status, 200);
    assert.match(await callback.text(), /Authorization successful/);
    assert.equal((await fixture.sql("SELECT refresh_token FROM user_tokens"))[0].refresh_token, "test-refresh");
    assert.equal((await fetch(`${fixture.baseUrl}/oauth2callback`)).status, 400);
});

test("stored Google authorization creates a sheet and posts an in-channel reply", async (t) => {
    const fixture = await createFixture(t);
    await fixture.sql("INSERT INTO user_tokens VALUES ('U_TEST', 'test', 'test-refresh', 0)");
    assert.equal((await fixture.send()).status, 200);
    await fixture.waitForMessages(2);
    assert.equal(fixture.state.created, 1);
    assert.equal(fixture.state.credentials.expiry_date, 0);
    assert.equal(typeof fixture.state.credentials.expiry_date, "number");
    assert.equal(fixture.messages[1].response_type, "in_channel");
    assert.match(fixture.messages[1].text, /https:\/\/example.test\/sheet/);
});

test("an existing sheet produces an ephemeral warning without creating another", async (t) => {
    const fixture = await createFixture(t);
    await fixture.sql("INSERT INTO user_tokens VALUES ('U_TEST', 'test', 'test-refresh', 0)");
    fixture.state.files = [{ id: "existing" }];
    assert.equal((await fixture.send()).status, 200);
    await fixture.waitForMessages(2);
    assert.equal(fixture.state.created, 0);
    assert.match(fixture.messages[1].text, /already exists/);
    assert.equal(fixture.messages[1].response_type, "ephemeral");
});

test("invalid Google grants request reauthorization without deleting other users", async (t) => {
    const fixture = await createFixture(t);
    await fixture.sql("INSERT INTO user_tokens VALUES ('U_TEST', 'test', 'test-refresh', 0), ('U_OTHER', 'test', 'other-refresh', 0)");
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
    const { tokens } = await auth.getToken("test-code");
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
