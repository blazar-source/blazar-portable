"use strict";
// Offline regressions: no Chromium, public DNS, Internet, personal profiles or
// privileged networking. Real sockets below are disposable loopback fixtures.
const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const net = require("node:net");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const {EventEmitter} = require("node:events");
const network = require("./worker_network.cjs");
const PUBLIC_IP = "93.184.216.34"; // Mock record only; never dialed.
const publicRecords = () => [{address: PUBLIC_IP, family: 4}];
const tick = () => new Promise(resolve => setImmediate(resolve));
const deferred = () => {
  let resolve, reject;
  const promise = new Promise((yes, no) => {resolve = yes; reject = no;});
  return {promise, resolve, reject};
};
async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return server.address().port;
}
const closeServer = server => new Promise(resolve => server.close(resolve));
async function requestProxy(proxy, url) {
  const address = new URL(proxy.server);
  return new Promise((resolve, reject) => {
    const req = http.request({host: "127.0.0.1", port: Number(address.port),
      path: url, method: "GET", agent: false, timeout: 2000}, res => {
      let body = "";
      res.on("data", chunk => {body += chunk;});
      res.on("end", () => resolve({status: res.statusCode, body, headers: res.headers}));
    });
    req.on("error", reject);
    req.on("timeout", () => req.destroy(new Error("fixture timed out")));
    req.end();
  });
}
async function requestConnect(proxy, authority, afterConnect = null) {
  const address = new URL(proxy.server);
  return new Promise((resolve, reject) => {
    const req = http.request({host: "127.0.0.1", port: Number(address.port),
      method: "CONNECT", path: authority, agent: false, timeout: 2000});
    req.on("error", reject);
    req.on("timeout", () => req.destroy(new Error("fixture timed out")));
    req.on("connect", async (res, socket, head) => {
      try {
        const body = afterConnect ? await afterConnect(socket, head) : "";
        resolve({status: res.statusCode, body});
      } catch (error) {reject(error);} finally {socket.destroy();}
    });
    req.end();
  });
}
async function echoFixture() {
  const sockets = new Set();
  const server = net.createServer(socket => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => {});
    socket.pipe(socket);
  });
  const port = await listen(server);
  return {port, async close() {
    for (const socket of sockets) socket.destroy();
    await closeServer(server);
  }};
}
function readEcho(socket) {
  return new Promise((resolve, reject) => {
    socket.once("data", data => resolve(data.toString()));
    socket.once("error", reject);
    socket.write("opaque TLS fixture bytes");
  });
}

test("production URLs canonicalize exact domains and HTTPS port 443", () => {
  assert.equal(network.normalizeUrl("https://EXAMPLE.org.:443/a?q=b").url, "https://example.org/a?q=b");
  assert.equal(network.checkDomain("assets.example.org"), "assets.example.org");
});
test("production rejects schemes, URL credentials, IP spellings and arbitrary ports", () => {
  for (const url of ["http://example.org/", "https://example.org:444/", "https://u:p@example.org/",
    "file:///etc/hosts", "ftp://example.org/", "https://127.0.0.1/", "https://2130706433/",
    "https://0x7f000001/", "https://[::1]/", "https://localhost/", "https://x.local/",
    "https://-bad.example.org/", "https://example.org\\@evil.example/", " https://example.org/"]) {
    assert.throws(() => network.normalizeUrl(url), undefined, url);
  }
});
test("test profile allows only literal HTTP loopback; no public HTTP or arbitrary HTTPS port", () => {
  assert.equal(network.normalizeUrl("http://127.0.0.1:12345/", true).origin, "http://127.0.0.1:12345");
  for (const url of ["http://localhost:12345/", "http://127.0.0.2:12345/", "http://example.org/",
    "https://example.org:444/", "http://[::1]:12345/", "https://127.0.0.1:12345/"]) {
    assert.throws(() => network.normalizeUrl(url, true), undefined, url);
  }
});
test("IPv4 policy denies private, loopback, link-local, shared, reserved and special ranges", () => {
  for (const address of ["0.0.0.0", "0.1.2.3", "10.1.2.3", "100.64.0.1", "100.127.255.255",
    "127.0.0.1", "127.20.30.40", "169.254.169.254", "172.16.0.1", "172.31.255.255",
    "192.0.0.1", "192.0.2.1", "192.88.99.1", "192.168.1.1", "198.18.0.1",
    "198.19.255.255", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1",
    "255.255.255.255", "127.1", "0x7f000001", "not-an-address"]) {
    assert.equal(network.isPublicAddress(address), false, address);
  }
  assert.equal(network.isPublicAddress(PUBLIC_IP), true);
});
test("IPv6 policy denies mapped IPs, NAT64, transitions, local and documentation ranges", () => {
  for (const address of ["::", "::1", "::ffff:127.0.0.1", "::ffff:5db8:d822",
    "::127.0.0.1", "64:ff9b::7f00:1", "64:ff9b:1::1", "100::1", "2001::1",
    "2001:2::1", "2001:db8::1", "2002:7f00:1::", "3fff::1", "5f00::1", "fc00::1",
    "fd00::1", "fe80::1", "fe80::1%eth0", "fec0::1", "ff02::1"]) {
    assert.equal(network.isPublicAddress(address), false, address);
  }
  assert.equal(network.isPublicAddress("2600::1234"), true);
});
test("DNS validates all A and AAAA records and passes explicit all/verbatim lookup options", async () => {
  let options;
  const records = await network.resolvePublicAddresses("example.org", async (host, given) => {
    assert.equal(host, "example.org"); options = given;
    return [{address: "2600::1234", family: 6}, ...publicRecords()];
  });
  assert.deepEqual(options, {all: true, verbatim: true});
  assert.deepEqual(records.map(r => r.family), [4, 6]);
});
test("public-looking DNS aliases, mixed answers, mapped IPv6 and malformed records fail closed", async () => {
  for (const records of [[], [{address: "127.0.0.1", family: 4}],
    [...publicRecords(), {address: "10.0.0.1", family: 4}],
    [...publicRecords(), {address: "::1", family: 6}],
    [{address: "::ffff:127.0.0.1", family: 6}], [{address: PUBLIC_IP, family: 6}],
    [{address: "2600::1234", family: 4}], [{address: PUBLIC_IP}], null]) {
    await assert.rejects(network.resolvePublicAddresses("alias.example.org", async () => records), /DNS destination denied/);
  }
});
test("CONNECT authority is exact host:443, never suffix, credentials, path, IPv6 or nonstandard port", () => {
  const hosts = new Set(["example.org"]);
  assert.equal(network.parseAuthority("EXAMPLE.org:443", hosts), "example.org");
  for (const authority of ["evil.example.org:443", "example.org.evil.com:443", "example.org:80",
    "example.org:8443", "example.org:0443", "example.org", "https://example.org:443",
    "example.org:443/path", "user@example.org:443", "127.0.0.1:443", "[::1]:443",
    "example.org:443\r\nX:bad"]) {
    assert.throws(() => network.parseAuthority(authority, hosts), undefined, authority);
  }
});
test("owner public-HTTPS mode permits new domains but denies private destinations", async () => {
  const fixture = await echoFixture();
  let dials = 0;
  const proxy = await network.createEgressProxy({hosts:null}, {
    lookup: async host => host === "internal.example.org"
      ? [{address:"127.0.0.1",family:4}]
      : host === "mixed.example.org"
        ? [...publicRecords(), {address:"169.254.169.254",family:4}]
        : publicRecords(),
    connect: options => {
      assert.equal(options.host, PUBLIC_IP);
      dials++;
      return net.connect({host:"127.0.0.1",port:fixture.port});
    },
  });
  try {
    const ok = await requestConnect(proxy, "new-public-domain.example.org:443", readEcho);
    assert.equal(ok.status, 200);
    assert.equal((await requestConnect(proxy, "localhost:443")).status, 403);
    assert.equal((await requestConnect(proxy, "127.0.0.1:443")).status, 403);
    assert.equal((await requestConnect(proxy, "internal.example.org:443")).status, 403);
    assert.equal((await requestConnect(proxy, "mixed.example.org:443")).status, 403);
    assert.equal(dials, 1);
    assert.equal(proxy.bypass, "<-loopback>");
  } finally {await proxy.close(); await fixture.close();}
});
test("production proxy refuses plaintext HTTP before any lookup or upstream connection", async () => {
  let lookups = 0, dials = 0;
  const proxy = await network.createEgressProxy({hosts: ["example.org"]}, {
    lookup: async () => {lookups++; return publicRecords();},
    connect: () => {dials++; throw new Error("must not dial");},
  });
  try {
    for (const target of ["http://example.org/", "http://127.0.0.1:7400/health", "http://localhost/"]) {
      assert.equal((await requestProxy(proxy, target)).status, 403);
    }
    assert.equal(lookups, 0); assert.equal(dials, 0);
  } finally {await proxy.close();}
});
test("proxy denies forbidden redirect authorities before DNS and connect", async () => {
  let lookups = 0;
  const proxy = await network.createEgressProxy({hosts: ["example.org"]}, {
    lookup: async () => {lookups++; throw new Error("must not resolve");},
  });
  try {
    for (const authority of ["outside.example.org:443", "localhost:443", "127.0.0.1:443",
      "example.org:8443", "[::1]:443"]) assert.equal((await requestConnect(proxy, authority)).status, 403);
    assert.equal(lookups, 0);
  } finally {await proxy.close();}
});
test("allowed CONNECT pins the validated numeric address and tunnels opaque bytes end-to-end", async () => {
  const fixture = await echoFixture();
  const dials = [];
  const proxy = await network.createEgressProxy({hosts: ["example.org"]}, {
    lookup: async () => publicRecords(),
    connect: options => {dials.push(options); return net.connect({host: "127.0.0.1", port: fixture.port});},
  });
  try {
    const response = await requestConnect(proxy, "example.org:443", readEcho);
    assert.equal(response.status, 200); assert.equal(response.body, "opaque TLS fixture bytes");
    assert.equal(dials.length, 1); assert.equal(dials[0].host, PUBLIC_IP);
    assert.equal(dials[0].port, 443); assert.equal(dials[0].family, 4);
    dials[0].lookup("example.org", {}, error => assert.match(error.message, /unpinned lookup denied/));
    assert.equal(proxy.bypass, "<-loopback>");
  } finally {await proxy.close(); await fixture.close();}
});
test("DNS rebinding between CONNECT attempts is denied; first socket never re-resolves", async () => {
  const fixture = await echoFixture();
  let lookups = 0, dials = 0;
  const proxy = await network.createEgressProxy({hosts: ["alias.example.org"]}, {
    lookup: async () => ++lookups === 1 ? publicRecords() : [{address: "127.0.0.1", family: 4}],
    connect: options => {dials++; assert.equal(options.host, PUBLIC_IP);
      return net.connect({host: "127.0.0.1", port: fixture.port});},
  });
  try {
    assert.equal((await requestConnect(proxy, "alias.example.org:443", readEcho)).status, 200);
    assert.equal((await requestConnect(proxy, "alias.example.org:443")).status, 403);
    assert.equal(lookups, 2); assert.equal(dials, 1);
  } finally {await proxy.close(); await fixture.close();}
});
test("mixed public/private DNS answer cannot create even one upstream socket", async () => {
  let dials = 0;
  const proxy = await network.createEgressProxy({hosts: ["example.org"]}, {
    lookup: async () => [...publicRecords(), {address: "169.254.169.254", family: 4}],
    connect: () => {dials++; throw new Error("must not dial");},
  });
  try {
    assert.equal((await requestConnect(proxy, "example.org:443")).status, 403);
    assert.equal(dials, 0);
  } finally {await proxy.close();}
});
test("proxy shutdown during DNS prevents a late connection and repeated close is harmless", async () => {
  const answer = deferred(), began = deferred();
  let dials = 0;
  const proxy = await network.createEgressProxy({hosts: ["example.org"]}, {
    lookup: async () => {began.resolve(); return answer.promise;},
    connect: () => {dials++; throw new Error("must not dial");},
  });
  const attempt = requestConnect(proxy, "example.org:443").catch(() => null);
  await began.promise;
  await Promise.all([proxy.close(), proxy.close()]);
  answer.resolve(publicRecords());
  await attempt; await tick();
  assert.equal(dials, 0);
});
test("test HTTP proxy forwards one origin and blocks redirect to another loopback port", async () => {
  let outsideHits = 0;
  const outside = http.createServer((_req, res) => {outsideHits++; res.end("outside");});
  const outsidePort = await listen(outside);
  const inside = http.createServer((_req, res) => {
    res.writeHead(302, {Location: `http://127.0.0.1:${outsidePort}/outside`}); res.end();
  });
  const insidePort = await listen(inside);
  const origin = `http://127.0.0.1:${insidePort}`;
  const proxy = await network.createEgressProxy({hosts: ["127.0.0.1"], testProfile: true, testOrigin: origin});
  try {
    const first = await requestProxy(proxy, origin + "/");
    assert.equal(first.status, 302);
    assert.equal((await requestProxy(proxy, first.headers.location)).status, 403);
    assert.equal((await requestProxy(proxy, `http://localhost:${insidePort}/`)).status, 403);
    assert.equal(outsideHits, 0);
  } finally {await proxy.close(); await closeServer(inside); await closeServer(outside);}
});
test("test-origin exception cannot be enabled without explicit constructor test profile", async () => {
  await assert.rejects(network.createEgressProxy({hosts: ["example.org"], testOrigin: "http://127.0.0.1:12345"}));
  await assert.rejects(network.createEgressProxy({hosts: ["example.org"], testProfile: true,
    testOrigin: "http://127.0.0.1:12345"}), /invalid test origin/);
});

function workerHarness(options = {}) {
  const state = {launches: [], contexts: [], proxies: [], browsers: []};
  const fakeNetwork = {...network, async createEgressProxy(config) {
    if (options.proxyWait) await options.proxyWait(config);
    const proxy = {config, server: `http://127.0.0.1:${15000 + state.proxies.length}`,
      bypass: "<-loopback>", closed: 0, async close() {this.closed++;}};
    state.proxies.push(proxy); return proxy;
  }};
  const chromium = {async launch(config) {
    state.launches.push(config);
    if (options.launchWait) await options.launchWait();
    if (options.launchFails) throw new Error("launch fixture failure");
    const instance = new EventEmitter();
    instance.connected = true;
    instance.isConnected = () => instance.connected;
    instance.close = async () => {instance.connected = false; instance.emit("disconnected");};
    instance.newContext = async config => {
      if (options.contextWait) await options.contextWait();
      if (options.contextFails) throw new Error("context fixture failure");
      const context = new EventEmitter();
      context.config = config; context.closeCalls = 0;
      context.setDefaultTimeout = () => {};
      context.route = async (_pattern, handler) => {context.routeHandler = handler;
        if (options.routeFails) throw new Error("route fixture failure");};
      if (!options.noWebSocketBlocking) context.routeWebSocket = async () => {};
      context.close = async () => {
        context.closeCalls++;
        if (options.closeWait) await options.closeWait();
        context.emit("close");
      };
      context.newPage = async () => {
        let current = "about:blank";
        return {on() {}, isClosed() {return false;}, async bringToFront() {}, async goto(url) {
          if (options.gotoFails) throw new Error("goto fixture failure");
          if (options.gotoWait) await options.gotoWait();
          current = options.finalUrl || url;
        }, async title() {return "fixture";}, url() {return current;}};
      };
      state.contexts.push(context); return context;
    };
    state.browsers.push(instance); return instance;
  }};
  const source = fs.readFileSync(path.join(__dirname, "server.cjs"), "utf8").split("async function handle(req,res)")[0];
  const sandbox = {require(name) {
    if (name === "playwright-core") return {chromium};
    if (name === "./worker_network.cjs") return fakeNetwork;
    if (name === "./worker_auth.cjs") return {};
    if (name === "./profile_policy.cjs") return require("./profile_policy.cjs");
    return require(name);
  }, process: {env: {BLAZAR_BROWSER_EXECUTABLE: "/fixture/chrome.exe", ...(options.env || {})},
    argv: ["node", "server.cjs", ...(options.argv || [])]}, __dirname, URL, Buffer};
  vm.createContext(sandbox);
  vm.runInContext(source + "\nglobalThis.api={start,navigate,action,normalizeUrl,hostAllowed,cleanupSession,shutdownOwnedResources," +
    "count:()=>sessions.size,slots:()=>sessionSlots.size,ids:()=>[...sessionSlots.keys()]," +
    "stop:async()=>{for(const id of [...sessionSlots.keys()])await cleanupSession(id);await Promise.allSettled([...browsers.values()].map(b=>b.close()));}};", sandbox);
  return {...state, api: sandbox.api};
}
test("inherited test env alone does not enable worker HTTP policy", () => {
  const worker = workerHarness({env: {BLAZAR_BROWSER_TEST_MODE: "1"}});
  assert.throws(() => worker.api.normalizeUrl("http://127.0.0.1:12345/"));
  const explicit = workerHarness({env: {BLAZAR_BROWSER_TEST_MODE: "1"}, argv: ["--test-profile"]});
  assert.equal(explicit.api.normalizeUrl("http://127.0.0.1:12345/").host, "127.0.0.1");
});
test("five concurrent exact start calls reserve two slots and share one browser launch", async () => {
  const begin = deferred();
  const worker = workerHarness({launchWait: () => begin.promise});
  const attempts = Array.from({length: 5}, () => worker.api.start({url: "https://example.org/"}));
  const all = Promise.allSettled(attempts);
  assert.equal(worker.api.slots(), 2);
  await tick();
  assert.equal(worker.launches.length, 1);
  begin.resolve();
  const results = await all;
  assert.equal(results.filter(result => result.status === "fulfilled").length, 2);
  assert.equal(results.filter(result => result.status === "rejected" && /session limit/.test(result.reason.message)).length, 3);
  assert.equal(worker.api.count(), 2); assert.equal(worker.contexts.length, 2);
  await worker.api.stop(); assert.equal(worker.api.slots(), 0);
});
test("every context has a dedicated proxy, deny-all default proxy and no loopback/direct bypass", async () => {
  const worker = workerHarness();
  await Promise.all([worker.api.start({url: "https://example.org/"}),
    worker.api.start({url: "https://example.com/", allowed_hosts: ["assets.example.com"]})]);
  assert.notEqual(worker.contexts[0].config.proxy.server, worker.contexts[1].config.proxy.server);
  assert.ok(worker.proxies.some(proxy => proxy.config.hosts.length === 0));
  for (const context of worker.contexts) {
    assert.equal(context.config.proxy.bypass, "<-loopback>");
    assert.equal(context.config.serviceWorkers, "block");
    assert.equal(context.config.acceptDownloads, false);
  }
  const config = worker.launches[0];
  assert.equal(config.chromiumSandbox, true);
  assert.ok(!config.args.some(flag => flag === "--no-sandbox" || flag === "--disable-setuid-sandbox"));
  assert.equal(config.proxy.bypass, "<-loopback>");
  for (const flag of ["--proxy-bypass-list=<-loopback>", "--disable-quic", "--disable-http2",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]) assert.ok(config.args.includes(flag));
  assert.ok(!JSON.stringify(config).includes("direct://"));
  await worker.api.stop();
});
test("shared launch failure releases every reservation and every created proxy", async () => {
  const worker = workerHarness({launchFails: true});
  const results = await Promise.allSettled([worker.api.start({url: "https://example.org/"}),
    worker.api.start({url: "https://example.org/"})]);
  assert.ok(results.every(result => result.status === "rejected"));
  assert.equal(worker.launches.length, 1); assert.equal(worker.api.slots(), 0);
  assert.ok(worker.proxies.every(proxy => proxy.closed === 1));
  await assert.rejects(worker.api.start({url: "https://example.org/"}), /launch fixture failure/);
  assert.equal(worker.launches.length, 2); assert.equal(worker.api.slots(), 0);
});
test("newContext failure releases capacity and its proxy", async () => {
  const worker = workerHarness({contextFails: true});
  await assert.rejects(worker.api.start({url: "https://example.org/"}), /context fixture failure/);
  assert.equal(worker.api.slots(), 0); assert.equal(worker.api.count(), 0);
  assert.equal(worker.proxies.filter(proxy => proxy.config.hosts.length).every(proxy => proxy.closed === 1), true);
  await worker.api.stop();
});
test("routing setup failure closes already acquired context and proxy", async () => {
  const worker = workerHarness({routeFails: true});
  await assert.rejects(worker.api.start({url: "https://example.org/"}), /route fixture failure/);
  assert.equal(worker.contexts[0].closeCalls, 1); assert.equal(worker.api.slots(), 0);
  await worker.api.stop();
});
test("navigation failure releases capacity, context and proxy", async () => {
  const worker = workerHarness({gotoFails: true});
  await assert.rejects(worker.api.start({url: "https://example.org/"}), /goto fixture failure/);
  assert.equal(worker.contexts[0].closeCalls, 1); assert.equal(worker.api.slots(), 0);
  await worker.api.stop();
});
test("unsupported WebSocket interception fails closed and frees context", async () => {
  const worker = workerHarness({noWebSocketBlocking: true});
  await assert.rejects(worker.api.start({url: "https://example.org/"}), /WebSocket blocking unavailable/);
  assert.equal(worker.contexts[0].closeCalls, 1); assert.equal(worker.api.slots(), 0);
  await worker.api.stop();
});
test("concurrent cleanup is idempotent and closing resources retain capacity until closed", async () => {
  const closing = deferred();
  const worker = workerHarness({closeWait: () => closing.promise});
  const a = await worker.api.start({url: "https://example.org/"});
  await worker.api.start({url: "https://example.org/"});
  const closeOne = worker.api.cleanupSession(a.session_id);
  const closeAgain = worker.api.cleanupSession(a.session_id);
  await tick(); assert.equal(worker.api.slots(), 2);
  await assert.rejects(worker.api.start({url: "https://example.org/"}), /session limit/);
  closing.resolve(); await Promise.all([closeOne, closeAgain]);
  assert.equal(worker.contexts[0].closeCalls, 1); assert.equal(worker.api.slots(), 1);
  await worker.api.cleanupSession(a.session_id); assert.equal(worker.api.slots(), 1);
  await worker.api.start({url: "https://example.org/"});
  await worker.api.stop(); assert.equal(worker.api.slots(), 0);
});
test("browser disconnect releases its ready sessions without touching a later browser", async () => {
  const worker = workerHarness();
  await worker.api.start({url: "https://example.org/"});
  const old = worker.browsers[0];
  old.connected = false; old.emit("disconnected");
  await tick(); assert.equal(worker.api.slots(), 0);
  await worker.api.start({url: "https://example.org/"});
  assert.equal(worker.browsers.length, 2);
  old.emit("disconnected"); await tick();
  assert.equal(worker.api.count(), 1); assert.equal(worker.api.slots(), 1);
  await worker.api.stop();
});
test("context close/reap cleanup releases the slot and later duplicate cleanup cannot underflow", async () => {
  const worker = workerHarness();
  const first = await worker.api.start({url: "https://example.org/"});
  worker.contexts[0].emit("close"); await tick();
  await worker.api.cleanupSession(first.session_id);
  assert.equal(worker.api.slots(), 0); assert.equal(worker.api.count(), 0);
  await worker.api.start({url: "https://example.org/"});
  await worker.api.start({url: "https://example.org/"});
  await assert.rejects(worker.api.start({url: "https://example.org/"}), /session limit/);
  await worker.api.stop();
});
test("cleanup during pending proxy acquisition waits and closes late resources", async () => {
  const acquiring = deferred();
  const worker = workerHarness({proxyWait: () => acquiring.promise});
  const start = worker.api.start({url: "https://example.org/"});
  const rejection = assert.rejects(start, /browser session closed/);
  const cleanup = worker.api.cleanupSession(worker.api.ids()[0]);
  await tick(); assert.equal(worker.api.slots(), 1);
  acquiring.resolve(); await Promise.all([cleanup, rejection]);
  assert.equal(worker.api.slots(), 0); assert.equal(worker.proxies[0].closed, 1);
  assert.equal(worker.launches.length, 0);
});
test("cleanup during pending context acquisition waits and closes late context exactly once", async () => {
  const acquiring = deferred();
  const worker = workerHarness({contextWait: () => acquiring.promise});
  const start = worker.api.start({url: "https://example.org/"});
  const rejection = assert.rejects(start, /browser session closed/);
  await tick();
  const cleanup = worker.api.cleanupSession(worker.api.ids()[0]);
  await tick(); assert.equal(worker.api.slots(), 1);
  acquiring.resolve(); await Promise.all([cleanup, rejection]);
  assert.equal(worker.contexts[0].closeCalls, 1); assert.equal(worker.api.slots(), 0);
  await worker.api.stop();
});
test("final URL check is defense in depth and cannot publish an outside-allowlist session", async () => {
  const worker = workerHarness({finalUrl: "https://outside.example.org/"});
  await assert.rejects(worker.api.start({url: "https://example.org/"}), /navigation destination denied/);
  assert.equal(worker.api.count(), 0); assert.equal(worker.api.slots(), 0);
  await worker.api.stop();
});
test("three additional exact hosts remain supported and four are rejected before launch", async () => {
  const worker = workerHarness();
  const result = await worker.api.start({url: "https://example.org/",
    allowed_hosts: ["a.example.org", "b.example.org", "c.example.org"]});
  assert.equal(result.hosts.length, 4);
  await assert.rejects(worker.api.start({url: "https://example.org/",
    allowed_hosts: ["a.example.org", "b.example.org", "c.example.org", "d.example.org"]}), /at most three/);
  assert.equal(worker.api.slots(), 1);
  await worker.api.stop();
});
test("owned shutdown is idempotent, closes contexts/browser/proxies and rejects new starts", async () => {
  const worker = workerHarness();
  await Promise.all([worker.api.start({url: "https://example.org/"}),
    worker.api.start({url: "https://example.org/"})]);
  await Promise.all([worker.api.shutdownOwnedResources(), worker.api.shutdownOwnedResources()]);
  assert.equal(worker.api.slots(), 0); assert.equal(worker.api.count(), 0);
  assert.equal(worker.browsers[0].isConnected(), false);
  assert.ok(worker.proxies.every(proxy => proxy.closed > 0));
  assert.ok(worker.contexts.every(context => context.closeCalls === 1));
  await assert.rejects(worker.api.start({url: "https://example.org/"}), /worker stopping/);
});
test("owned shutdown waits for a pending launch and closes the late browser without a context leak", async () => {
  const launched = deferred();
  const worker = workerHarness({launchWait: () => launched.promise});
  const attempt = worker.api.start({url: "https://example.org/"});
  const rejection = assert.rejects(attempt, /browser session closed/);
  await tick();
  const stopped = worker.api.shutdownOwnedResources();
  await tick(); assert.equal(worker.api.slots(), 1);
  launched.resolve(); await Promise.all([stopped, rejection]);
  assert.equal(worker.api.slots(), 0); assert.equal(worker.contexts.length, 0);
  assert.equal(worker.browsers[0].isConnected(), false);
  assert.ok(worker.proxies.every(proxy => proxy.closed > 0));
});

test("browser 2 separates headed and headless launches and validates session limits", async () => {
  const worker=workerHarness();
  try {
    const a=await worker.api.start({url:"https://example.org/",mode:"headed",ttl_minutes:1440,action_timeout_ms:120000});
    const b=await worker.api.start({url:"https://example.org/"});
    assert.equal(a.mode,"headed");
    assert.equal(a.ttl_minutes,1440);
    assert.equal(a.action_timeout_ms,120000);
    assert.equal(b.mode,"headless");
    assert.deepEqual(worker.launches.map(x=>x.headless),[false,true]);
    assert.equal(worker.api.count(),2);
  } finally {await worker.api.stop();}
});
test("browser 2 rejects invalid mode, TTL and timeout before launching", async () => {
  const worker=workerHarness();
  for (const opts of [{mode:"cdp"},{ttl_minutes:1441},{ttl_minutes:0},{action_timeout_ms:120001},{action_timeout_ms:999}]) {
    await assert.rejects(worker.api.start({url:"https://example.org/",...opts}),/invalid/);
  }
  assert.equal(worker.launches.length,0);
});
test("browser 2 opens and switches only tabs in the same authorized context", async () => {
  const worker=workerHarness();
  try {
    const {session_id}=await worker.api.start({url:"https://example.org/"});
    const first=await worker.api.action({session_id,action:"tab_list"});
    assert.equal(first.tabs.length,1);
    const second=await worker.api.action({session_id,action:"tab_new",value:"https://example.org/second"});
    assert.equal(second.url,"https://example.org/second");
    assert.equal((await worker.api.action({session_id,action:"tab_list"})).tabs.length,2);
    await worker.api.action({session_id,action:"tab_switch",value:first.tabs[0].tab_id});
    await assert.rejects(worker.api.action({session_id,action:"tab_new",value:"https://other.example/"}),/domain denied/);
    await assert.rejects(worker.api.action({session_id,action:"tab_switch",value:"unknown"}),/tab not found/);
  } finally {await worker.api.stop();}
});

test("streaming sessions retain the exact-host egress proxy without HTTP body interception", async () => {
  const worker=workerHarness();
  try {
    const started=await worker.api.start({url:"https://example.org/",allowed_hosts:["example.org"],stream_uploads:true});
    assert.equal(started.stream_uploads,true);
    assert.equal(worker.contexts[0].routeHandler,undefined);
    assert.equal(worker.proxies.some(p=>p.config.hosts&&p.config.hosts.includes("example.org")),true);
    await assert.rejects(worker.api.start({url:"https://example.org/",stream_uploads:"yes"}),/invalid stream_uploads/);
  } finally {await worker.api.stop();}
});

test("Google sign-in CONNECT is denied before DNS",()=>{
  assert.throws(()=>network.parseAuthority("accounts.google.com:443",null));
  assert.throws(()=>network.parseAuthority("ACCOUNTS.GOOGLE.COM:443",new Set(["accounts.google.com"])));
  assert.equal(network.parseAuthority("example.org:443",null),"example.org");
});
