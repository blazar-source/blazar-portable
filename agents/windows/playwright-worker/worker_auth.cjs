"use strict";
/* Browser-only, ephemeral challenge authentication. No Agent credentials.
 * Canonical strings are UTF-8 fields joined by LF with no trailing LF.
 * The shared key never appears in an HTTP header, body, argv, or log.
 */
const crypto = require("node:crypto");

const REQUEST_DOMAIN = "blazar-browser-request-v1";
const RESPONSE_DOMAIN = "blazar-browser-response-v1";
const DEFAULT_WINDOW_MS = 30_000;
const DEFAULT_MAX_NONCES = 4096;
const NONCE = /^[a-f0-9]{48}$/;
const SIGNATURE = /^[a-f0-9]{64}$/;

function decodeKey(key) {
  if (typeof key !== "string" || !SIGNATURE.test(key)) {
    throw new Error("a 32-byte ephemeral browser key is required");
  }
  return Buffer.from(key, "hex");
}
function digest(body) {
  if (!Buffer.isBuffer(body)) throw new TypeError("raw body must be a Buffer");
  return crypto.createHash("sha256").update(body).digest("hex");
}
function mac(key, fields) {
  return crypto.createHmac("sha256", key).update(fields.join("\n"), "utf8").digest("hex");
}
function constantTimeEqual(actual, expected) {
  return typeof actual === "string" && SIGNATURE.test(actual)
    && crypto.timingSafeEqual(Buffer.from(actual, "hex"), Buffer.from(expected, "hex"));
}
function header(headers, name) {
  if (!headers) return null;
  if (typeof headers.get === "function") return headers.get(name);
  const entries = Object.entries(headers).filter(([key]) => key.toLowerCase() === name);
  return entries.length === 1 && typeof entries[0][1] === "string" ? entries[0][1] : null;
}
function requestFields(method, route, timestamp, nonce, body) {
  return [REQUEST_DOMAIN, method, route, timestamp, nonce, digest(body)];
}
function responseFields(nonce, status, body) {
  return [RESPONSE_DOMAIN, nonce, String(status), digest(body)];
}
function requestTargetValid(method, route) {
  return typeof method === "string" && /^[A-Z]+$/.test(method)
    && typeof route === "string" && route.startsWith("/")
    && route.length <= 2048 && !/[\x00-\x20\x7f]/.test(route);
}

function createRequestHeaders({key, method, route, body = Buffer.alloc(0),
                               timestamp = Date.now(), nonce = crypto.randomBytes(24).toString("hex")}) {
  const secret = decodeKey(key);
  if (!requestTargetValid(method, route) || !Number.isSafeInteger(timestamp) || timestamp < 0
      || typeof nonce !== "string" || !NONCE.test(nonce)) {
    throw new Error("invalid browser authentication input");
  }
  const stamp = String(timestamp);
  return {"X-Blazar-Timestamp": stamp, "X-Blazar-Nonce": nonce,
          "X-Blazar-Signature": mac(secret, requestFields(method, route, stamp, nonce, body))};
}

function verifyResponse({key, nonce, status, body, headers}) {
  const secret = decodeKey(key);
  const receivedNonce = header(headers, "x-blazar-nonce");
  const signature = header(headers, "x-blazar-response-signature");
  if (typeof nonce !== "string" || !NONCE.test(nonce)
      || typeof receivedNonce !== "string" || !NONCE.test(receivedNonce)
      || !Number.isInteger(status) || status < 100 || status > 599 || !Buffer.isBuffer(body)) return false;
  return crypto.timingSafeEqual(Buffer.from(nonce, "hex"), Buffer.from(receivedNonce, "hex"))
    && constantTimeEqual(signature, mac(secret, responseFields(nonce, status, body)));
}

function createWorkerAuth({key, now = Date.now, windowMs = DEFAULT_WINDOW_MS,
                           maxNonces = DEFAULT_MAX_NONCES}) {
  const secret = decodeKey(key);
  if (typeof now !== "function" || !Number.isSafeInteger(windowMs) || windowMs < 1
      || !Number.isSafeInteger(maxNonces) || maxNonces < 1) throw new Error("invalid authentication limits");
  const seen = new Map();
  function verifyRequest(req, body) {
    const timestamp = header(req.headers, "x-blazar-timestamp");
    const nonce = header(req.headers, "x-blazar-nonce");
    const signature = header(req.headers, "x-blazar-signature");
    if (!requestTargetValid(req.method, req.url) || !Buffer.isBuffer(body)
        || typeof timestamp !== "string" || !/^(0|[1-9][0-9]{0,15})$/.test(timestamp)
        || typeof nonce !== "string" || !NONCE.test(nonce)) return {ok: false};
    const stamp = Number(timestamp);
    const current = now();
    if (!Number.isSafeInteger(stamp) || !Number.isSafeInteger(current)
        || Math.abs(current - stamp) > windowMs) return {ok: false};
    const expected = mac(secret, requestFields(req.method, req.url, timestamp, nonce, body));
    if (!constantTimeEqual(signature, expected)) return {ok: false};
    // Never evict a live nonce to make room: that would reopen a replay window.
    // A future-skewed request stays remembered until its own window expires.
    for (const [oldNonce, expires] of seen) if (expires < current) seen.delete(oldNonce);
    if (seen.has(nonce) || seen.size >= maxNonces) return {ok: false};
    seen.set(nonce, stamp + windowMs);
    return {ok: true, nonce};
  }
  function signResponse(nonce, status, body) {
    if (typeof nonce !== "string" || !NONCE.test(nonce)
        || !Number.isInteger(status) || status < 100 || status > 599) {
      throw new Error("invalid browser response authentication input");
    }
    return {"X-Blazar-Nonce": nonce,
            "X-Blazar-Response-Signature": mac(secret, responseFields(nonce, status, body))};
  }
  return Object.freeze({verifyRequest, signResponse});
}

module.exports = {createWorkerAuth, createRequestHeaders, verifyResponse,
                  REQUEST_DOMAIN, RESPONSE_DOMAIN, DEFAULT_WINDOW_MS, DEFAULT_MAX_NONCES};
