// Vercel serverless function: sends an SMS through the Sailup API.
// GET  -> health/configuration check
// POST -> send one SMS
//
// Required env var: SAILUP_API_KEY  (starts with "sailup_")
// Optional env var: SAILUP_SENDER_ID (default sender ID if the client doesn't send one)

const SAILUP_API_KEY = process.env.SAILUP_API_KEY || "";
const SAILUP_SENDER_ID = process.env.SAILUP_SENDER_ID || "";
const SAILUP_BASE = "https://api.sailup.io/v1";

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.end(body);
}

// Normalise a Ghana number to E.164 (+233…). Returns null when invalid.
function normalizePhone(raw) {
  if (typeof raw !== "string" && typeof raw !== "number") return null;
  let d = String(raw).replace(/[^\d]/g, "");
  if (d.startsWith("00")) d = d.slice(2);
  if (d.length === 10 && d.startsWith("0")) d = "233" + d.slice(1); // local 0… -> 233…
  if (!/^233\d{9}$/.test(d)) return null;
  return "+" + d;
}

function normalizeSender(raw) {
  if (!raw || typeof raw !== "string") return null;
  const s = raw.trim();
  if (!/^[A-Za-z0-9]{3,11}$/.test(s)) return null;
  return s;
}

async function readBody(req) {
  if (req.body !== undefined && req.body !== null) {
    if (typeof req.body === "string") {
      try { return JSON.parse(req.body); } catch (e) { return null; }
    }
    return req.body;
  }
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  if (!chunks.length) return null;
  try { return JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch (e) { return null; }
}

module.exports = async function handler(req, res) {
  if (req.method === "OPTIONS") return sendJson(res, 204, {});

  if (req.method === "GET") {
    return sendJson(res, 200, {
      ok: true,
      configured: Boolean(SAILUP_API_KEY),
      senderId: SAILUP_SENDER_ID || null,
      provider: "sailup",
    });
  }

  if (req.method !== "POST") return sendJson(res, 405, { ok: false, error: "Method not allowed" });

  if (!SAILUP_API_KEY) {
    return sendJson(res, 500, {
      ok: false,
      error: "Server is missing SAILUP_API_KEY. Add it in Vercel → Settings → Environment Variables, then redeploy.",
    });
  }

  const payload = await readBody(req);
  if (!payload) return sendJson(res, 400, { ok: false, error: "Invalid JSON body." });

  const to = normalizePhone(payload.to);
  if (!to) {
    return sendJson(res, 400, {
      ok: false,
      error: "Invalid recipient number. Use a Ghana number like 0201234567 or +233201234567.",
    });
  }

  const from = normalizeSender(payload.from) || normalizeSender(SAILUP_SENDER_ID);
  if (!from) {
    return sendJson(res, 400, {
      ok: false,
      error: "Invalid or missing sender ID. Provide a registered sender ID (3–11 letters/digits).",
    });
  }

  const message = typeof payload.body === "string" ? payload.body : "";
  if (!message.trim()) return sendJson(res, 400, { ok: false, error: "Message body is empty." });
  if (Array.from(message).length > 1000) {
    return sendJson(res, 400, { ok: false, error: "Message is too long (max 1000 characters)." });
  }

  let upstream;
  try {
    upstream = await fetch(`${SAILUP_BASE}/sms/`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${SAILUP_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ from, to: [to], body: message }),
    });
  } catch (e) {
    return sendJson(res, 502, { ok: false, error: "Could not reach Sailup.", detail: String(e && e.message || e) });
  }

  let data = null;
  try { data = await upstream.json(); } catch (e) { data = null; }

  if (!upstream.ok) {
    return sendJson(res, upstream.status || 502, {
      ok: false,
      error: data && data.detail ? String(data.detail) : `Sailup returned HTTP ${upstream.status}.`,
      detail: data,
    });
  }

  return sendJson(res, 200, { ok: true, result: data });
};
