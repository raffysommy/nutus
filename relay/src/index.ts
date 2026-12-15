// SPDX-License-Identifier: GPL-3.0-or-later
//
// nutus wake relay (docs/design/secure-channel.md, "ntfy and wake pushes"). `POST /wake` with
// `{"token": "<FCM registration token>"}` sends that phone an empty,
// high-priority Firebase message; the phone then reads its requests from
// ntfy. The relay holds the Firebase key, stores nothing, and never sees a
// request: wakes carry no data.
//
// Answers: 204 sent; 400 bad input; 404 other paths; 410 token no longer
// registered (the laptop drops it); 429 rate limited; 502 Firebase failed;
// 503 not configured.

interface RateLimit {
  limit(o: { key: string }): Promise<{ success: boolean }>;
}

interface Env {
  FCM_SERVICE_ACCOUNT?: string;
  PER_TOKEN: RateLimit;
  PER_IP: RateLimit;
}

interface ServiceAccount {
  project_id: string;
  client_email: string;
  private_key: string;
  token_uri?: string;
}

const SCOPE = "https://www.googleapis.com/auth/firebase.messaging";
const TOKEN_URI = "https://oauth2.googleapis.com/token";
// FCM registration tokens: URL-safe base64 plus ':'; about 150–200 chars.
const TOKEN_RE = /^[A-Za-z0-9_:\-]{32,512}$/;

let cached: { token: string; until: number } | undefined;

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname !== "/wake") return text(404, "not found");
    if (req.method !== "POST") return text(405, "POST only");
    if (!env.FCM_SERVICE_ACCOUNT) return text(503, "not configured");

    const ip = req.headers.get("CF-Connecting-IP") ?? "unknown";
    if (!(await env.PER_IP.limit({ key: ip })).success) return text(429, "slow down");

    const body = await req.text();
    if (body.length > 1024) return text(400, "too large");
    let token: unknown;
    try {
      token = (JSON.parse(body) as { token?: unknown }).token;
    } catch {
      return text(400, "bad json");
    }
    if (typeof token !== "string" || !TOKEN_RE.test(token)) return text(400, "bad token");
    if (!(await env.PER_TOKEN.limit({ key: token })).success) return text(429, "slow down");

    let sa: ServiceAccount;
    try {
      sa = JSON.parse(env.FCM_SERVICE_ACCOUNT) as ServiceAccount;
    } catch {
      return text(503, "not configured");
    }
    let access: string;
    try {
      access = await accessToken(sa);
    } catch {
      return text(502, "firebase auth failed");
    }
    const r = await fetch(
      `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(sa.project_id)}/messages:send`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${access}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          message: {
            token,
            data: { nutus: "wake" },
            android: { priority: "HIGH", ttl: "120s" },
          },
        }),
      },
    );
    if (r.ok) return new Response(null, { status: 204 });
    if (r.status === 404) return text(410, "unregistered");
    if (r.status === 400) return text(400, "rejected by firebase");
    if (r.status === 401 || r.status === 403) cached = undefined;
    return text(502, `firebase ${r.status}`);
  },
};

function text(status: number, s: string): Response {
  return new Response(s + "\n", { status, headers: { "Content-Type": "text/plain" } });
}

/** An OAuth access token for FCM, from a signed JWT (RFC 7523), cached. */
async function accessToken(sa: ServiceAccount): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  if (cached && cached.until > now + 60) return cached.token;
  const aud = sa.token_uri ?? TOKEN_URI;
  const head = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claims = b64url(
    JSON.stringify({ iss: sa.client_email, scope: SCOPE, aud, iat: now, exp: now + 3600 }),
  );
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pem(sa.private_key),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(`${head}.${claims}`),
  );
  const r = await fetch(aud, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: `${head}.${claims}.${b64url(sig)}`,
    }),
  });
  if (!r.ok) throw new Error(`token ${r.status}`);
  const j = (await r.json()) as { access_token: string; expires_in: number };
  cached = { token: j.access_token, until: now + j.expires_in };
  return j.access_token;
}

function pem(p: string): ArrayBuffer {
  const b = atob(p.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""));
  const out = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
  return out.buffer;
}

function b64url(v: string | ArrayBuffer): string {
  const bytes = typeof v === "string" ? new TextEncoder().encode(v) : new Uint8Array(v);
  let s = "";
  for (const x of bytes) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
