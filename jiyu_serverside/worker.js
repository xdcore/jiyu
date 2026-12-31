// Jiyu Stealth's TCP way behind a Cloudflare Worker: it hands the WebSocket on to the server, and sees nothing in it.
// SERVER: a name whose DNS record is the server's address, the record not proxied ("DNS only"), and the port.
// A bare address does not do: Cloudflare's fetch refuses one.
const SERVER = "server.example.com:3478";

export default {
  fetch(request) {
    if (request.headers.get("Upgrade") !== "websocket") return new Response("Not found", { status: 404 });
    return fetch(new Request(`http://${SERVER}${new URL(request.url).pathname}`, request));
  },
};
