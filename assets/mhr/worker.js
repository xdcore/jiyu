// Hiddify MHR exit for Cloudflare Workers. Based on mhr-cfw's worker.js
// (https://github.com/denuitt1/mhr-cfw-go, MIT License, Copyright (c) 2026).
//
// dash.cloudflare.com > Workers & Pages > Create > Worker: paste this file, Deploy. Put the Worker's
// URL (https://<name>.<account>.workers.dev) in Hiddify > Settings > MHR, then download Code.gs again:
// the script sends each request here. AUTH_KEY is Code.gs's: without it, anyone could use your Worker.

const AUTH_KEY = "__AUTH_KEY__";

export default {
  async fetch(request) {
    if (request.method !== "POST") return json({ e: "MHR exit is running" });
    if (request.headers.get("x-mhr-key") !== AUTH_KEY) return json({ e: "unauthorized" }, 401);
    try {
      const req = await request.json();
      const target = new URL(req.u);
      if (target.hostname === new URL(request.url).hostname) return json({ e: "self-fetch blocked" }, 400);
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.h || {})) headers.set(k, v);
      const init = { method: (req.m || "GET").toUpperCase(), headers, redirect: req.r === true ? "follow" : "manual" };
      if (req.b) {
        init.body = Uint8Array.from(atob(req.b), (c) => c.charCodeAt(0));
        if (req.ct && !headers.has("content-type")) headers.set("content-type", req.ct);
      }
      const resp = await fetch(target.toString(), init);
      const bytes = new Uint8Array(await resp.arrayBuffer());
      let binary = "";
      for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
      const h = {};
      resp.headers.forEach((v, k) => { h[k] = v; });
      const cookies = typeof resp.headers.getSetCookie === "function" ? resp.headers.getSetCookie() : [];
      if (cookies.length) h["set-cookie"] = cookies;
      return json({ s: resp.status, h, b: btoa(binary) });
    } catch (err) {
      return json({ e: String(err) });
    }
  },
};

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json" } });
}
