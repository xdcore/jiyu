// Hiddify MHR relay for Google Apps Script. Based on mhr-cfw's Code.gs
// (https://github.com/denuitt1/mhr-cfw-go, MIT License, Copyright (c) 2026).
//
// 1. script.google.com > New project: paste this file over the code there, and save.
// 2. Deploy > New deployment > type Web app. Execute as: Me. Who has access: Anyone. Deploy.
// 3. Allow the access it asks for, copy the Deployment ID, and paste it in Hiddify > Settings > MHR.
// Hiddify filled in AUTH_KEY: keep it secret, it lets anyone use your relay. Each Google account has
// a daily quota of fetches; deployments of other accounts add theirs.

const AUTH_KEY = "__AUTH_KEY__";
// Empty: the script fetches each site itself. Your Cloudflare Worker's URL (worker.js, with the same
// AUTH_KEY): the sites see Cloudflare instead of Google, and fewer of them block it.
const WORKER_URL = "__WORKER_URL__";

const SKIP_HEADERS = {
  host: 1, connection: 1, "content-length": 1, "transfer-encoding": 1, "proxy-connection": 1,
  "proxy-authorization": 1, "accept-encoding": 1, "content-type": 1,
};
// what UrlFetchApp sends: HEAD goes as GET (Hiddify sends the browser no body back), OPTIONS is
// answered here
const METHODS = { GET: "get", POST: "post", PUT: "put", PATCH: "patch", DELETE: "delete", HEAD: "get" };

function doPost(e) {
  try {
    var req = JSON.parse(e.postData.contents);
    if (req.k !== AUTH_KEY) return _json({ e: "unauthorized" });
    if (Array.isArray(req.q)) return _json({ q: _relay(req.q) });
    return _json(_relay([req])[0]);
  } catch (err) {
    return _json({ e: String(err) });
  }
}

function doGet() {
  return HtmlService.createHtmlOutput("<p>MHR relay is running.</p>");
}

// _relay fetches the requests all at once. When one of them cannot connect, fetchAll fails them
// all: each is then fetched again alone.
function _relay(items) {
  var results = [], requests = [], index = [];
  for (var i = 0; i < items.length; i++) {
    var item = items[i] || {};
    var method = String(item.m || "GET").toUpperCase();
    if (typeof item.u !== "string" || !/^https?:\/\//i.test(item.u)) {
      results[i] = { e: "bad url" };
    } else if (!WORKER_URL && method === "OPTIONS") {
      results[i] = _preflight(item.h || {});
    } else if (!WORKER_URL && !METHODS[method]) {
      results[i] = { e: "Apps Script cannot send " + method };
    } else {
      requests.push(WORKER_URL ? _toWorker(item) : _toSite(item, method));
      index.push(i);
    }
  }
  if (requests.length) {
    var answers;
    try {
      answers = UrlFetchApp.fetchAll(requests);
    } catch (err) {
      answers = requests.map(function (request) {
        try {
          return UrlFetchApp.fetch(request.url, request);
        } catch (e) {
          return { error: String(e) };
        }
      });
    }
    for (var j = 0; j < answers.length; j++) results[index[j]] = _answer(answers[j]);
  }
  return results;
}

function _headers(h) {
  var headers = {};
  for (var k in h || {}) {
    if (Object.prototype.hasOwnProperty.call(h, k) && !SKIP_HEADERS[k.toLowerCase()]) headers[k] = h[k];
  }
  return headers;
}

function _toSite(item, method) {
  var request = {
    url: item.u, method: METHODS[method], headers: _headers(item.h), muteHttpExceptions: true,
    followRedirects: item.r === true, validateHttpsCertificates: true,
  };
  if (item.b && method !== "GET" && method !== "HEAD") {
    request.payload = Utilities.base64Decode(item.b);
    if (item.ct) request.contentType = item.ct;
  }
  return request;
}

function _toWorker(item) {
  return {
    url: WORKER_URL, method: "post", contentType: "application/json", headers: { "x-mhr-key": AUTH_KEY },
    payload: JSON.stringify({ u: item.u, m: item.m || "GET", h: _headers(item.h), b: item.b || null, ct: item.ct || null, r: item.r === true }),
    muteHttpExceptions: true, followRedirects: false,
  };
}

function _answer(response) {
  if (response.error) return { e: response.error };
  if (WORKER_URL) {
    try {
      return JSON.parse(response.getContentText());
    } catch (e) {
      return { e: "the Worker did not answer JSON (HTTP " + response.getResponseCode() + ")" };
    }
  }
  return { s: response.getResponseCode(), h: response.getAllHeaders(), b: Utilities.base64Encode(response.getContent()) };
}

// UrlFetchApp cannot send OPTIONS: a CORS preflight is allowed here, and the site still decides on
// the request that follows.
function _preflight(h) {
  var lower = {};
  for (var k in h) lower[k.toLowerCase()] = h[k];
  return {
    s: 204,
    h: {
      "Access-Control-Allow-Origin": lower["origin"] || "*",
      "Access-Control-Allow-Methods": lower["access-control-request-method"] || "GET, POST, PUT, PATCH, DELETE",
      "Access-Control-Allow-Headers": lower["access-control-request-headers"] || "*",
      "Access-Control-Allow-Credentials": "true",
      "Access-Control-Max-Age": "600",
    },
    b: "",
  };
}

function _json(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj)).setMimeType(ContentService.MimeType.JSON);
}
