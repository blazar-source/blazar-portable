"use strict";
// Browser egress policy. No environment switches, external packages, TLS interception,
// PAC, system proxy inheritance, or DIRECT fallback. Dependency injection is only
// a constructor argument for the offline test harness; server.cjs never supplies it.
const http = require("node:http");
const net = require("node:net");
const dns = require("node:dns").promises;

function policyError(message) {
  const error = new Error(message);
  error.isPolicy = true;
  return error;
}
function checkDomain(host, testProfile = false) {
  if (typeof host !== "string" || host.length > 253) throw policyError("invalid hostname");
  const value = host.toLowerCase().replace(/\.$/, "");
  if (net.isIP(value)) {
    if (testProfile && value === "127.0.0.1") return value;
    throw policyError("direct IP denied");
  }
  if (!value.includes(".") || !value.split(".").every(label =>
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw policyError("invalid hostname");
  }
  if ([".local", ".lan", ".internal", ".localhost", ".invalid", ".test",
       ".home", ".home.arpa", ".localdomain"].some(suffix => value.endsWith(suffix))) {
    throw policyError("private hostname denied");
  }
  return value;
}
function normalizeUrl(value, testProfile = false) {
  if (typeof value !== "string" || value.length > 2048 || /[\x00-\x20\x7f\\]/.test(value)) {
    throw policyError("invalid URL");
  }
  let parsed;
  try { parsed = new URL(value); } catch (_) { throw policyError("invalid URL"); }
  if (parsed.username || parsed.password) throw policyError("URL credentials denied");
  const host = checkDomain(parsed.hostname, testProfile);
  const testHttp = testProfile && host === "127.0.0.1" && parsed.protocol === "http:";
  if (!testHttp && parsed.protocol !== "https:") throw policyError("HTTPS required");
  if (!testHttp && parsed.port && parsed.port !== "443") throw policyError("nonstandard port denied");
  // IP literals are never allowed for production HTTPS, including in the test profile.
  if (host === "127.0.0.1" && !testHttp) throw policyError("test fixture must use HTTP");
  parsed.hostname = host;
  return {url: parsed.href, host, origin: parsed.origin, protocol: parsed.protocol,
          port: Number(parsed.port || (testHttp ? 80 : 443))};
}

// Conservative public-unicast policy, based on the IANA special-purpose registries.
// Whole special ranges are denied even when they contain a narrow global exception.
// IPv4-mapped, NAT64 and transition IPv6 are rejected, not unwrapped and re-resolved.
const blockedV4 = new net.BlockList();
for (const [base, bits] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
  ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24],
  ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16],
  ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24],
  ["224.0.0.0", 4], ["240.0.0.0", 4],
]) blockedV4.addSubnet(base, bits, "ipv4");
const globalV6 = new net.BlockList();
globalV6.addSubnet("2000::", 3, "ipv6");
const blockedV6 = new net.BlockList();
for (const [base, bits] of [
  ["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["3fff::", 20],
]) blockedV6.addSubnet(base, bits, "ipv6");
function isPublicAddress(address) {
  if (typeof address !== "string" || address.includes("%")) return false;
  const family = net.isIP(address);
  if (family === 4) return !blockedV4.check(address, "ipv4");
  return family === 6 && globalV6.check(address, "ipv6") && !blockedV6.check(address, "ipv6");
}
async function resolvePublicAddresses(host, lookup = dns.lookup) {
  checkDomain(host);
  const records = await lookup(host, {all: true, verbatim: true});
  if (!Array.isArray(records) || records.length < 1 || records.length > 32 ||
      records.some(record => !record || net.isIP(record.address) !== record.family ||
        !isPublicAddress(record.address))) {
    throw policyError("DNS destination denied");
  }
  // Validate the entire result before selecting any address: mixed public/private
  // records fail closed. Connect below takes only this IP, never the original name.
  return [...new Map(records.map(record => [record.address, {
    address: record.address, family: record.family,
  }])).values()].sort((a, b) => a.family - b.family);
}
function timed(promise, milliseconds) {
  let timer;
  return Promise.race([promise, new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error("egress timeout")), milliseconds);
    timer.unref?.();
  })]).finally(() => clearTimeout(timer));
}
function ownerAuthHost(host){return String(host).toLowerCase().replace(/\.$/,"")==="accounts.google.com";}
function parseAuthority(authority, hosts) {
  if (typeof authority !== "string" || authority.length > 260 ||
      !/^[a-z0-9.-]+:443$/i.test(authority)) throw policyError("CONNECT authority denied");
  const host = checkDomain(authority.slice(0, -4));
  if(ownerAuthHost(host))throw policyError("Google sign-in is owner-only");
  if (hosts !== null && !hosts.has(host)) throw policyError("CONNECT host denied");
  return host;
}

async function createEgressProxy(options, dependencies = {}) {
  const {hosts = [], testProfile = false, testOrigin = null} = options || {};
  if (hosts !== null && (!Array.isArray(hosts) || hosts.length > 4)) throw policyError("invalid proxy allowlist");
  const allowed = hosts === null ? null : new Set(hosts.map(host => checkDomain(host, testProfile)));
  let fixture = null;
  if (testOrigin !== null) {
    if (!testProfile) throw policyError("test origin requires explicit test profile");
    fixture = normalizeUrl(testOrigin, true);
    if (fixture.host !== "127.0.0.1" || fixture.protocol !== "http:" ||
        !allowed || !allowed.has(fixture.host)) throw policyError("invalid test origin");
  }
  const lookup = dependencies.lookup || dns.lookup;
  const connect = dependencies.connect || (options => net.connect(options));
  const sockets = new Set();
  let closed = false;
  let closePromise = null;
  const track = socket => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
    socket.on("error", () => {});
    socket.setTimeout(30_000, () => socket.destroy());
    return socket;
  };
  function deny(socket, status = 403) {
    if (socket.destroyed) return;
    socket.end(`HTTP/1.1 ${status} Denied\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  }
  async function dial(records, client) {
    const deadline = Date.now() + 5_000;
    // Bounded retries, all to the same prevalidated answer set. No DNS relookup.
    for (const record of records.slice(0, 4)) {
      if (closed || client.destroyed || Date.now() >= deadline) throw new Error("egress closed");
      const upstream = track(connect({host: record.address, family: record.family, port: 443,
        lookup: (_host, _options, callback) => callback(new Error("unpinned lookup denied")),
      }));
      const abort = () => upstream.destroy();
      client.once("close", abort);
      try {
        await timed(new Promise((resolve, reject) => {
          upstream.once("connect", resolve);
          upstream.once("error", reject);
          upstream.once("close", () => reject(new Error("egress closed")));
        }), Math.min(1500, Math.max(1, deadline - Date.now())));
        if (closed || client.destroyed) throw new Error("egress closed");
        return upstream;
      } catch (_) {
        client.removeListener("close", abort);
        upstream.destroy();
      }
    }
    throw new Error("egress connect failed");
  }
  const server = http.createServer({maxHeaderSize: 8192, requestTimeout: 15_000,
    headersTimeout: 10_000}, (req, res) => {
    // Production never forwards plaintext HTTP (including redirects to HTTP).
    // The opt-in fixture exception names one exact loopback origin, not a subnet,
    // localhost alias, arbitrary port, or an env-configurable DNS override.
    let target;
    try {
      target = normalizeUrl(req.url, testProfile);
      if (closed || !fixture || target.origin !== fixture.origin ||
          target.protocol !== "http:" || req.headers.upgrade) throw new Error("denied");
    } catch (_) {
      res.writeHead(403, {"Content-Length": "0", "Connection": "close"});
      res.end();
      return;
    }
    const parsed = new URL(target.url);
    const headers = {...req.headers, host: parsed.host, connection: "close"};
    for (const name of Object.keys(headers)) if (name.startsWith("proxy-") || name === "upgrade") delete headers[name];
    const upstream = http.request({hostname: "127.0.0.1", port: target.port,
      path: parsed.pathname + parsed.search, method: req.method, headers, agent: false,
      timeout: 10_000}, response => {
      res.writeHead(response.statusCode, response.headers);
      response.pipe(res);
    });
    upstream.on("socket", track);
    upstream.on("timeout", () => upstream.destroy());
    upstream.on("error", () => {
      if (!res.headersSent) res.writeHead(502, {"Content-Length": "0"});
      res.end();
    });
    res.once("close", () => upstream.destroy());
    req.pipe(upstream);
  });
  server.maxConnections = 64;
  server.keepAliveTimeout = 1000;
  server.on("connection", track);
  server.on("clientError", (_error, socket) => deny(socket, 400));
  server.on("upgrade", (_req, socket) => deny(socket));
  server.on("connect", (req, client, head) => {
    client.pause();
    (async () => {
      const host = parseAuthority(req.url, allowed);
      if (closed || client.destroyed) throw new Error("egress closed");
      const records = await timed(resolvePublicAddresses(host, lookup), 5_000);
      const upstream = await dial(records, client);
      upstream.once("close", () => client.destroy());
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length) upstream.write(head);
      client.pipe(upstream);
      upstream.pipe(client);
      client.resume();
    })().catch(error => deny(client, error.isPolicy ? 403 : 502));
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {server.removeListener("error", reject); resolve();});
  });
  // Runtime listener failure is fail-closed for current and future connections.
  server.on("error", () => {closed = true; for (const socket of sockets) socket.destroy();});
  return {
    server: `http://127.0.0.1:${server.address().port}`,
    bypass: "<-loopback>",
    close() {
      if (closePromise) return closePromise;
      closed = true;
      for (const socket of sockets) socket.destroy();
      closePromise = new Promise(resolve => server.close(() => resolve()));
      return closePromise;
    },
  };
}

module.exports = {ownerAuthHost,checkDomain, normalizeUrl, isPublicAddress, resolvePublicAddresses,
  parseAuthority, createEgressProxy};
