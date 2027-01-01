// Google's Apps Script for the tests: runs Code.gs as it is, with what it calls made here as Google has it, one run a process.
// Usage: node apps_script.js Code.gs <the POST's body >the answer. SCRIPT_MS: how long Google takes to begin a run.
const fs = require("fs"), http = require("http"), { spawnSync } = require("child_process");

if (process.argv[2] === "--fetch") {
  // UrlFetchApp's requests, all at once; each ends after a minute
  const one = (r) => new Promise((done) => {
    const u = new URL(r.url), body = r.payload === undefined ? undefined : Buffer.from(r.payload, "base64");
    const headers = { ...r.headers, "User-Agent": "Mozilla/5.0 (compatible; Google-Apps-Script; beanserver; +https://script.google.com; id: x)" };
    if (body) headers["Content-Type"] = r.contentType || "application/x-www-form-urlencoded", headers["Content-Length"] = body.length;
    const q = http.request(u, { method: r.method.toUpperCase(), headers, timeout: 60000, agent: false }, (a) => {
      const parts = [];
      a.on("data", (d) => parts.push(d)).on("end", () => done({ status: a.statusCode, headers: a.headers, body: Buffer.concat(parts).toString("base64") }));
    });
    q.on("timeout", () => q.destroy(new Error("Timeout"))).on("error", (e) => done({ error: "Exception: Address unavailable: " + r.url + " " + e.message })).end(body);
  });
  Promise.all(JSON.parse(fs.readFileSync(0)).map(one)).then((all) => fs.writeSync(1, JSON.stringify(all)) && process.exit());
} else {
  // bytes are Java's there: from -128 to 127
  const signed = (buffer) => Array.from(new Int8Array(buffer));
  const bytes = (v) => (typeof v === "string" ? Buffer.from(v) : Buffer.from(Int8Array.from(v).buffer));
  const Utilities = { base64Decode: (s) => signed(Buffer.from(s, "base64")), base64Encode: (v) => bytes(v).toString("base64") };
  const fetchAll = (requests) => {
    for (const r of requests) for (const k in r.headers) if (/^(host|content-length)$/i.test(k)) throw new Error("Attribute provided with invalid value: Header:" + k);
    const sent = requests.map((r) => ({ url: r.url, method: r.method, headers: r.headers, contentType: r.contentType, payload: r.payload === undefined ? undefined : bytes(r.payload).toString("base64") }));
    const out = spawnSync(process.execPath, [__filename, "--fetch"], { input: JSON.stringify(sent), maxBuffer: 1 << 28 });
    return JSON.parse(out.stdout).map((a) => {
      if (a.error) throw new Error(a.error);
      const body = Buffer.from(a.body, "base64");
      if (body.length > 50 << 20) throw new Error("URLFetch response size exceeded");
      return { getResponseCode: () => a.status, getAllHeaders: () => a.headers, getContent: () => signed(body), getContentText: () => body.toString() };
    });
  };
  const UrlFetchApp = { fetchAll, fetch: (url, r) => fetchAll([{ ...r, url }])[0] };
  const ContentService = { MimeType: { JSON: "json" }, createTextOutput: (text) => ({ text, setMimeType() { return this; } }) };
  const code = fs.readFileSync(process.argv[2], "utf8").replace('"__AUTH_KEY__"', '"k"').replace('"__WORKER_URL__"', '""');
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Number(process.env.SCRIPT_MS || 0));
  const doPost = new Function("UrlFetchApp", "Utilities", "ContentService", "HtmlService", code + "\nreturn doPost;")(UrlFetchApp, Utilities, ContentService, {});
  fs.writeFileSync(1, doPost({ postData: { contents: fs.readFileSync(0, "utf8") } }).text);
}
