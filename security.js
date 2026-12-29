import crypto from "node:crypto";

const TOKEN_VERSION = "v1";
const KEY_PATTERN = /^[A-Za-z0-9+/]{43}=$/;

export function loadEncryptionKey(value) {
    if (typeof value === "string" && KEY_PATTERN.test(value)) {
        const key = Buffer.from(value, "base64");
        if (key.length === 32) return key;
    }
    throw new Error(
        "TOKEN_ENCRYPTION_KEY must be a base64-encoded 32-byte key; generate one with: openssl rand -base64 32"
    );
}

// The context (the Slack user ID) is authenticated but not encrypted, so a
// ciphertext copied to another user's row fails to decrypt.
export function encryptToken(key, plaintext, context) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(Buffer.from(context, "utf8"));
    const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    return [TOKEN_VERSION, iv, cipher.getAuthTag(), ciphertext]
        .map((part) => (typeof part === "string" ? part : part.toString("base64url")))
        .join(":");
}

export function decryptToken(key, payload, context) {
    try {
        const [version, iv, tag, ciphertext, ...extra] = String(payload).split(":");
        if (version !== TOKEN_VERSION || extra.length || !iv || !tag || !ciphertext) {
            throw new Error("unsupported format");
        }
        const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(iv, "base64url"));
        decipher.setAAD(Buffer.from(context, "utf8"));
        decipher.setAuthTag(Buffer.from(tag, "base64url"));
        return Buffer.concat([
            decipher.update(Buffer.from(ciphertext, "base64url")),
            decipher.final(),
        ]).toString("utf8");
    } catch {
        throw new Error("Stored token could not be decrypted");
    }
}

export function hashOAuthState(state) {
    return crypto.createHash("sha256").update(state).digest("hex");
}

// Only the hash is stored, so a leaked database can't be used to complete a pending authorization.
export function createOAuthState() {
    const state = crypto.randomBytes(32).toString("base64url");
    return { state, stateHash: hashOAuthState(state) };
}

export function escapeDriveQueryValue(value) {
    return value.replaceAll("\\", "\\\\").replaceAll("'", "\\'");
}

export function escapeSlackText(value) {
    return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}
