import assert from "node:assert/strict";
import crypto from "node:crypto";
import { test } from "node:test";
import {
    createOAuthState,
    decryptToken,
    encryptToken,
    escapeDriveQueryValue,
    escapeSlackText,
    hashOAuthState,
    loadEncryptionKey,
} from "./security.js";

const key = loadEncryptionKey(crypto.randomBytes(32).toString("base64"));

test("encryption keys must be base64-encoded 32-byte values", () => {
    for (const invalid of [undefined, "", "short", crypto.randomBytes(16).toString("base64"),
        crypto.randomBytes(48).toString("base64"), "!".repeat(44)]) {
        assert.throws(() => loadEncryptionKey(invalid), /TOKEN_ENCRYPTION_KEY/);
    }
    assert.equal(key.length, 32);
});

test("tokens round-trip, are randomized, and don't contain the plaintext", () => {
    const first = encryptToken(key, "test-refresh", "U_TEST");
    const second = encryptToken(key, "test-refresh", "U_TEST");
    assert.notEqual(first, second);
    assert.match(first, /^v1:/);
    assert.ok(!first.includes("test-refresh"));
    assert.equal(decryptToken(key, first, "U_TEST"), "test-refresh");
});

test("tampered, re-assigned, wrong-key, and malformed tokens are rejected", () => {
    const payload = encryptToken(key, "test-refresh", "U_TEST");
    const [version, iv, tag, ciphertext] = payload.split(":");
    const flipped = Buffer.from(ciphertext, "base64url");
    flipped[0] ^= 1;
    for (const [candidate, context, candidateKey] of [
        [[version, iv, tag, flipped.toString("base64url")].join(":"), "U_TEST", key],
        [payload, "U_OTHER", key],
        [payload, "U_TEST", loadEncryptionKey(crypto.randomBytes(32).toString("base64"))],
        ["v1:only:three", "U_TEST", key],
        ["v2:a:b:c", "U_TEST", key],
        [`${payload}:extra`, "U_TEST", key],
        ["", "U_TEST", key],
    ]) {
        assert.throws(() => decryptToken(candidateKey, candidate, context), /could not be decrypted/);
    }
});

test("OAuth states are unguessable and only their hashes are meant to be stored", () => {
    const states = Array.from({ length: 50 }, () => createOAuthState());
    assert.equal(new Set(states.map(({ state }) => state)).size, 50);
    for (const { state, stateHash } of states) {
        assert.match(state, /^[A-Za-z0-9_-]{43}$/);
        assert.match(stateHash, /^[a-f0-9]{64}$/);
        assert.equal(stateHash, hashOAuthState(state));
        assert.notEqual(stateHash, state);
    }
});

test("Drive query values escape quotes and backslashes", () => {
    assert.equal(escapeDriveQueryValue("Bob's sheet"), "Bob\\'s sheet");
    assert.equal(escapeDriveQueryValue("a\\b"), "a\\\\b");
    assert.equal(escapeDriveQueryValue("x\\' or name contains '"), "x\\\\\\' or name contains \\'");
});

test("Slack text escapes mention and link syntax", () => {
    assert.equal(escapeSlackText("<!channel> & <@U123>"), "&lt;!channel&gt; &amp; &lt;@U123&gt;");
});
