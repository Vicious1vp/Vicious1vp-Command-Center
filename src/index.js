const encoder = new TextEncoder();
const COOKIE = "__Host-vicious_session";
const ITERATIONS = 150000;
const SESSION_SECONDS = 8 * 60 * 60;

function hexToBytes(value) {
  if (!/^[0-9a-f]+$/i.test(value) || value.length % 2 !== 0) return null;
  return Uint8Array.from(value.match(/.{2}/g), h => parseInt(h, 16));
}
function equalBytes(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
async function derive(password, salt) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: ITERATIONS }, key, 256
  ));
}
async function signingKey(secret) {
  return crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
function toHex(bytes) { return [...bytes].map(b => b.toString(16).padStart(2, "0")).join(""); }
function htmlPage(body) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Vicious1vp Command Center</title>
<style>
*{box-sizing:border-box}body{min-height:100vh;margin:0;display:grid;place-items:center;background:#0d120e;color:#e9f7e7;font:16px system-ui,sans-serif}
main{width:min(440px,calc(100% - 36px));background:#172019;border:1px solid #365237;border-radius:18px;padding:32px}
h1{color:#78f84c;font-size:25px;margin:0 0 8px}p{color:#b3c5b0;line-height:1.5}
label{display:block;margin-top:20px;margin-bottom:8px}input{width:100%;padding:13px;background:#0c120d;border:1px solid #60765a;border-radius:8px;color:white;font:inherit}
button{width:100%;border:0;background:#78f84c;color:#0b1609;font:700 16px system-ui;padding:13px;border-radius:8px;margin-top:18px;cursor:pointer}
small{display:block;margin-top:16px;color:#acbca9}.error{color:#ffb9b9}
</style></head><body><main>${body}</main></body></html>`;
}
function response(body, status=200, headers={}) {
  return new Response(body,{status,headers:{
    "content-type":"text/html; charset=utf-8",
    "cache-control":"no-store",
    "x-content-type-options":"nosniff",
    "referrer-policy":"no-referrer",
    "x-frame-options":"DENY",
    "content-security-policy":"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "strict-transport-security":"max-age=31536000; includeSubDomains",
    ...headers
  }});
}
function redirect(headers={}) { return new Response(null,{status:303,headers:{"location":"/", "cache-control":"no-store",...headers}}); }
async function authenticated(request, key) {
  const match = (request.headers.get("cookie") || "").match(/(?:^|;\s*)__Host-vicious_session=([^;]+)/);
  if (!match) return false;
  const parts = match[1].split(".");
  if (parts.length !== 3 || !/^\d+$/.test(parts[0]) || !/^[0-9a-f]{32}$/.test(parts[1]) || !/^[0-9a-f]{64}$/.test(parts[2])) return false;
  const expiry = Number(parts[0]);
  if (!Number.isSafeInteger(expiry) || expiry <= Math.floor(Date.now()/1000) || expiry > Math.floor(Date.now()/1000)+SESSION_SECONDS) return false;
  const signed = encoder.encode(parts[0]+"."+parts[1]);
  return crypto.subtle.verify("HMAC", key, hexToBytes(parts[2]), signed);
}
function sameOrigin(request) {
  const origin = request.headers.get("origin");
  return origin === new URL(request.url).origin;
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    // Fail closed until both private secrets are configured in Cloudflare.
    const config = (env.ADMIN_PASSWORD_HASH || "").split(".");
    const salt = config.length === 2 ? hexToBytes(config[0]) : null;
    const expected = config.length === 2 ? hexToBytes(config[1]) : null;
    if (!salt || salt.length !== 16 || !expected || expected.length !== 32 ||
        !env.SESSION_SECRET || env.SESSION_SECRET.length < 32) {
      return response(htmlPage("<h1>Vicious1vp Command Center</h1><p>Security setup pending. No dashboard access is enabled.</p>"),503);
    }
    const key = await signingKey(env.SESSION_SECRET);
    const signedIn = await authenticated(request, key);
    if (url.pathname === "/logout" && request.method === "POST") {
      if (!sameOrigin(request) || !signedIn) return response("Forbidden",403);
      return redirect({"set-cookie":COOKIE+"=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict"});
    }
    if (url.pathname === "/login" && request.method === "POST") {
      if (!sameOrigin(request)) return response("Forbidden",403);
      if (!(request.headers.get("content-type") || "").startsWith("application/x-www-form-urlencoded")) return response("Unsupported Media Type",415);
      const body = await request.text();
      if (body.length > 2048) return response("Request too large",413);
      const password = new URLSearchParams(body).get("password") || "";
      const actual = await derive(password, salt);
      if (!password || !equalBytes(actual, expected)) {
        return response(htmlPage('<h1>Vicious1vp Command Center</h1><p class="error">Incorrect password.</p><form action="/login" method="post"><label for="password">Password</label><input id="password" name="password" type="password" required autocomplete="current-password"><button type="submit">Sign in</button></form>'),401);
      }
      const expiry = Math.floor(Date.now()/1000)+SESSION_SECONDS;
      const nonce = toHex(crypto.getRandomValues(new Uint8Array(16)));
      const payload = expiry+"."+nonce;
      const signature = toHex(new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(payload))));
      return redirect({"set-cookie":COOKIE+"="+payload+"."+signature+"; Path=/; Max-Age="+SESSION_SECONDS+"; HttpOnly; Secure; SameSite=Strict"});
    }
    if (request.method !== "GET" || url.pathname !== "/") return response("Not found",404);
    if (!signedIn) return response(htmlPage('<h1>Vicious1vp Command Center</h1><p>Private dashboard login</p><form action="/login" method="post"><label for="password">Password</label><input id="password" name="password" type="password" required autocomplete="current-password"><button type="submit">Sign in</button></form><small>Protected cloud dashboard</small>'));
    return response(htmlPage('<h1>Welcome to the Vicious Zone</h1><p>Secure login is working. Scheduling features are coming next.</p><form action="/logout" method="post"><button type="submit">Sign out</button></form>'));
  }
};
