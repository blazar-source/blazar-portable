"use strict";
/* Pure Node standard-library regressions: no npm, Playwright, or Chrome. */
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const {createWorkerAuth, createRequestHeaders, verifyResponse,
       REQUEST_DOMAIN, RESPONSE_DOMAIN} = require("./worker_auth.cjs");

const KEY = "01".repeat(32);
const OTHER_KEY = "02".repeat(32);
const NOW = 1_800_000_000_000;
const NONCE = "03".repeat(24);
const BODY = Buffer.from('{"url":"https://example.org/"}', "utf8");
function request(overrides = {}) {
  const input = {key: KEY, method: "POST", route: "/browser/start", body: BODY,
                 timestamp: NOW, nonce: NONCE, ...overrides};
  return {method: input.method, url: input.route, headers: createRequestHeaders(input)};
}
function auth(overrides = {}) { return createWorkerAuth({key: KEY, now: () => NOW, ...overrides}); }

// Execute the actual worker handler/startup code, with only the HTTP listener and
// unavailable browser dependency stubbed. No Chrome, npm or real browser runs.
function workerHarness(cleanup = async () => {}) {
  const events = [];
  const server = {listen(_port, _host, done) {done();}, address() {return {port: 12345};},
                  close(done) {events.push("server-close"); if (done) done();}, closeIdleConnections() {}};
  const environment = {BLAZAR_BROWSER_KEY: KEY, BLAZAR_BROWSER_EXECUTABLE: path.resolve("fixture-chrome")};
  const context = vm.createContext({Buffer, URL, __dirname,
    process: {env: environment, argv: ["node", "server.cjs"], stdout: {write() {}}, stderr: {write() {}},
              exit(code) {events.push("exit-" + code);}, on() {}},
    setInterval() {return {unref() {}};},
    require(name) {
      if (name === "http") return {createServer() {return server;}};
      if (name === "playwright-core") return {chromium: {launch() {throw new Error("no browser permitted");}}};
      return require(name);
    },
    cleanupHook: cleanup});
  const source = fs.readFileSync(path.join(__dirname, "server.cjs"), "utf8");
  vm.runInContext(source + "\nshutdownOwnedResources = cleanupHook; globalThis.exposed = {handle, TEST};", context);
  async function query({method = "GET", route = "/health", body = Buffer.alloc(0), headers} = {}) {
    headers = headers || createRequestHeaders({key: KEY, method, route, body});
    const req = {method, url: route, headers,
      async *[Symbol.asyncIterator]() {if (body.length) yield body;}};
    const response = {writeHead(status, responseHeaders) {this.status = status; this.headers = responseHeaders;},
                      end(bytes) {this.body = bytes; events.push("response");}};
    await context.exposed.handle(req, response);
    return {response, headers};
  }
  return {query, environment, events, testProfile: context.exposed.TEST};
}

test("worker requires an exact independent 32-byte key", () => {
  for (const key of [undefined, "", "short", "g".repeat(64), "a".repeat(63), Buffer.alloc(32)]) {
    assert.throws(() => createWorkerAuth({key}), /32-byte/);
  }
  assert.throws(() => auth({maxNonces: 0}), /limits/);
  assert.throws(() => auth({windowMs: -1}), /limits/);
});

test("signed request is accepted without disclosing either shared key or a Bearer", () => {
  const req = request();
  assert.deepEqual(auth().verifyRequest(req, BODY), {ok: true, nonce: NONCE});
  const wire = JSON.stringify(req);
  assert.equal(wire.includes(KEY), false);
  assert.equal(/bearer|authorization/i.test(wire), false);
});

test("empty GET body uses the same raw-byte digest protocol", () => {
  const body = Buffer.alloc(0);
  const req = request({method: "GET", route: "/health", body});
  assert.equal(auth().verifyRequest(req, body).ok, true);
});

test("raw body tampering is rejected and does not spend a valid nonce", () => {
  const worker = auth();
  assert.equal(worker.verifyRequest(request(), Buffer.from("{}")).ok, false);
  assert.equal(worker.verifyRequest(request(), BODY).ok, true);
});

test("method, route, timestamp and nonce are authenticated", () => {
  for (const change of [req => {req.method = "GET";}, req => {req.url = "/browser/close";},
                       req => {req.headers["X-Blazar-Timestamp"] = String(NOW + 1);},
                       req => {req.headers["X-Blazar-Nonce"] = "04".repeat(24);}]) {
    const req = request(); change(req);
    assert.equal(auth().verifyRequest(req, BODY).ok, false);
  }
});

test("malformed, duplicate, missing and forged signatures fail closed", () => {
  for (const mutate of [req => {delete req.headers["X-Blazar-Signature"];},
                        req => {req.headers["X-Blazar-Signature"] = "00".repeat(32);},
                        req => {req.headers["X-Blazar-Signature"] = "z".repeat(64);},
                        req => {req.headers["x-blazar-signature"] = req.headers["X-Blazar-Signature"];},
                        req => {req.headers["X-Blazar-Nonce"] += ", " + NONCE;},
                        req => {req.headers["X-Blazar-Timestamp"] = "0" + NOW;},
                        req => {req.headers["X-Blazar-Nonce"] = [NONCE];}]) {
    const req = request(); mutate(req);
    assert.equal(auth().verifyRequest(req, BODY).ok, false);
  }
});

test("a request nonce is accepted only once", () => {
  const worker = auth();
  const req = request();
  assert.equal(worker.verifyRequest(req, BODY).ok, true);
  assert.equal(worker.verifyRequest(req, BODY).ok, false);
});

test("expired requests and excessive future clock skew are denied", () => {
  for (const timestamp of [NOW - 30_001, NOW + 30_001]) {
    assert.equal(auth().verifyRequest(request({timestamp}), BODY).ok, false);
  }
  for (const timestamp of [NOW - 30_000, NOW + 30_000]) {
    assert.equal(auth().verifyRequest(request({timestamp}), BODY).ok, true);
  }
});

test("bounded replay cache rejects overflow instead of evicting live nonces", () => {
  const worker = auth({maxNonces: 2});
  assert.equal(worker.verifyRequest(request(), BODY).ok, true);
  assert.equal(worker.verifyRequest(request({nonce: "04".repeat(24)}), BODY).ok, true);
  assert.equal(worker.verifyRequest(request({nonce: "05".repeat(24)}), BODY).ok, false);
  assert.equal(worker.verifyRequest(request(), BODY).ok, false);
});

test("cache expires old entries without making an old signed request replayable", () => {
  let now = NOW;
  const worker = auth({maxNonces: 1, now: () => now});
  const old = request();
  assert.equal(worker.verifyRequest(old, BODY).ok, true);
  now += 30_001;
  assert.equal(worker.verifyRequest(old, BODY).ok, false);
  assert.equal(worker.verifyRequest(request({timestamp: now, nonce: "04".repeat(24)}), BODY).ok, true);
});

test("future-skewed nonce stays cached for its complete acceptance window", () => {
  let now = NOW;
  const worker = auth({now: () => now});
  const req = request({timestamp: NOW + 30_000});
  assert.equal(worker.verifyRequest(req, BODY).ok, true);
  now = NOW + 30_001;
  assert.equal(worker.verifyRequest(req, BODY).ok, false);
});

test("responses bind exact bytes, HTTP status and originating request nonce", () => {
  const body = Buffer.from('{"ok":true}');
  const headers = auth().signResponse(NONCE, 200, body);
  const input = {key: KEY, nonce: NONCE, status: 200, body, headers};
  assert.equal(verifyResponse(input), true);
  assert.equal(verifyResponse({...input, body: Buffer.from('{"ok":false}')}), false);
  assert.equal(verifyResponse({...input, status: 201}), false);
  assert.equal(verifyResponse({...input, nonce: "04".repeat(24)}), false);
  assert.equal(verifyResponse({...input, headers: {}}), false);
  assert.equal(verifyResponse({...input, headers: {...headers, "x-blazar-nonce": NONCE}}), false);
});

test("request and response MACs are domain-separated", () => {
  assert.notEqual(REQUEST_DOMAIN, RESPONSE_DOMAIN);
  const body = Buffer.from('{"ok":true}');
  const signature = request().headers["X-Blazar-Signature"];
  assert.equal(verifyResponse({key: KEY, nonce: NONCE, status: 200, body,
    headers: {"X-Blazar-Nonce": NONCE, "X-Blazar-Response-Signature": signature}}), false);
});

test("another proxy or worker key cannot authenticate this instance", () => {
  assert.equal(auth({key: OTHER_KEY}).verifyRequest(request(), BODY).ok, false);
  const body = Buffer.from("{}");
  assert.equal(verifyResponse({key: OTHER_KEY, nonce: NONCE, status: 200, body,
                               headers: auth().signResponse(NONCE, 200, body)}), false);
});

test("canonical format matches independently constructed protocol strings", () => {
  const hash = crypto.createHash("sha256").update(BODY).digest("hex");
  const independent = crypto.createHmac("sha256", Buffer.from(KEY, "hex"))
    .update(`blazar-browser-request-v1\nPOST\n/browser/start\n${NOW}\n${NONCE}\n${hash}`)
    .digest("hex");
  assert.equal(request().headers["X-Blazar-Signature"], independent);
  const response = crypto.createHmac("sha256", Buffer.from(KEY, "hex"))
    .update(`blazar-browser-response-v1\n${NONCE}\n404\n${hash}`).digest("hex");
  assert.equal(auth().signResponse(NONCE, 404, BODY)["X-Blazar-Response-Signature"], response);
});

test("helper input validation rejects ambiguous protocol fields", () => {
  for (const overrides of [{method: "GET\nPOST"}, {route: "/health\n200"},
                           {nonce: "short"}, {timestamp: 1.5}]) {
    assert.throws(() => request(overrides), /input/);
  }
  assert.equal(auth().verifyRequest(request(), "not a Buffer").ok, false);
  assert.throws(() => auth().signResponse("short", 200, BODY), /input/);
  assert.throws(() => auth().signResponse(NONCE, 999, BODY), /input/);
});

test("local HTTP round trip verifies request and response, then denies replay", async t => {
  const worker = createWorkerAuth({key: KEY});
  let accepted = 0;
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const part of req) chunks.push(part);
    const verified = worker.verifyRequest(req, Buffer.concat(chunks));
    if (!verified.ok) {res.writeHead(401); res.end("unauthorized"); return;}
    accepted++;
    const body = Buffer.from('{"ok":true}');
    res.writeHead(200, worker.signResponse(verified.nonce, 200, body));
    res.end(body);
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const headers = createRequestHeaders({key: KEY, method: "GET", route: "/health"});
  const url = "http://127.0.0.1:" + server.address().port + "/health";
  const first = await fetch(url, {headers});
  const body = Buffer.from(await first.arrayBuffer());
  assert.equal(verifyResponse({key: KEY, nonce: headers["X-Blazar-Nonce"], status: first.status,
                               body, headers: first.headers}), true);
  const replay = await fetch(url, {headers});
  await replay.arrayBuffer();
  assert.equal(replay.status, 401);
  assert.equal(accepted, 1);
});

test("production handler authenticates health and removes key before child launches", async () => {
  const worker = workerHarness();
  assert.equal(worker.testProfile, false);
  assert.equal(worker.environment.BLAZAR_BROWSER_KEY, undefined);
  const {response, headers} = await worker.query();
  assert.equal(verifyResponse({key: KEY, nonce: headers["X-Blazar-Nonce"], ...response}), true);
  const body = JSON.parse(response.body);
  assert.equal(body.worker, "blazar-browser");
  assert.equal(body.version, "0.4.3");
});

test("production handler rejects a legacy Bearer without invoking cleanup", async () => {
  let cleaned = 0;
  const worker = workerHarness(async () => {cleaned++;});
  const {response} = await worker.query({method: "POST", route: "/browser/shutdown",
    headers: {Authorization: "Bearer DUMMY_AGENT_PAIRING_TOKEN"}});
  assert.equal(response.status, 401);
  assert.equal(cleaned, 0);
  assert.equal(response.headers["X-Blazar-Response-Signature"], undefined);
  assert.deepEqual(worker.events, ["response"]);
});

test("production handler rejects body tampering and repeated request nonces", async () => {
  const worker = workerHarness();
  const headers = createRequestHeaders({key: KEY, method: "POST", route: "/browser/shutdown", body: BODY});
  const altered = await worker.query({method: "POST", route: "/browser/shutdown", body: Buffer.from("{}"), headers});
  assert.equal(altered.response.status, 401);
  const healthHeaders = createRequestHeaders({key: KEY, method: "GET", route: "/health"});
  assert.equal((await worker.query({headers: healthHeaders})).response.status, 200);
  assert.equal((await worker.query({headers: healthHeaders})).response.status, 401);
});

test("production handler signs JSON validation errors after authenticating bytes", async () => {
  const worker = workerHarness();
  const {response, headers} = await worker.query({method: "POST", route: "/browser/start", body: Buffer.from("null")});
  assert.equal(response.status, 400);
  assert.equal(verifyResponse({key: KEY, nonce: headers["X-Blazar-Nonce"], ...response}), true);
  assert.equal(JSON.parse(response.body).ok, false);
});

test("production shutdown waits for owned cleanup before signed reply and exit", async () => {
  let release, entered;
  const started = new Promise(resolve => {entered = resolve;});
  const pending = new Promise(resolve => {release = resolve;});
  const worker = workerHarness(async () => {entered(); await pending;});
  const operation = worker.query({method: "POST", route: "/browser/shutdown", body: Buffer.from("{}")});
  await started;
  assert.deepEqual(worker.events, []);
  release();
  const {response, headers} = await operation;
  assert.equal(verifyResponse({key: KEY, nonce: headers["X-Blazar-Nonce"], ...response}), true);
  assert.equal(JSON.parse(response.body).shutdown, true);
  assert.deepEqual(worker.events, ["response", "server-close", "exit-0"]);
});
