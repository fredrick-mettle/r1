export const runtime = "nodejs";

const SAILUP_API_KEY = process.env.SAILUP_API_KEY || "";
const SAILUP_SENDER_ID = process.env.SAILUP_SENDER_ID || "";
const SAILUP_BASE = "https://api.sailup.io/v1";

function json(status, obj) {
  return Response.json(obj, {
    status,
    headers: { "Access-Control-Allow-Origin": "*" },
  });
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

export async function GET() {
  return json(200, {
    ok: true,
    configured: Boolean(SAILUP_API_KEY),
    senderId: SAILUP_SENDER_ID || null,
    provider: "sailup",
  });
}

export async function POST(req) {
  if (!SAILUP_API_KEY) {
    return json(500, {
      ok: false,
      error:
        "Server is missing SAILUP_API_KEY. Add it in Vercel → Settings → Environment Variables, then redeploy.",
    });
  }

  let payload = null;
  try {
    payload = await req.json();
  } catch {
    payload = null;
  }
  if (!payload) return json(400, { ok: false, error: "Invalid JSON body." });

  const to = normalizePhone(payload.to);
  if (!to) {
    return json(400, {
      ok: false,
      error: "Invalid recipient number. Use a Ghana number like 0201234567 or +233201234567.",
    });
  }

  const from = normalizeSender(payload.from) || normalizeSender(SAILUP_SENDER_ID);
  if (!from) {
    return json(400, {
      ok: false,
      error:
        "Invalid or missing sender ID. Provide a registered sender ID (3–11 letters/digits).",
    });
  }

  const message = typeof payload.body === "string" ? payload.body : "";
  if (!message.trim()) return json(400, { ok: false, error: "Message body is empty." });
  if (Array.from(message).length > 1000) {
    return json(400, { ok: false, error: "Message is too long (max 1000 characters)." });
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
    return json(502, {
      ok: false,
      error: "Could not reach Sailup.",
      detail: String((e && e.message) || e),
    });
  }

  let data = null;
  try {
    data = await upstream.json();
  } catch {
    data = null;
  }

  if (!upstream.ok) {
    return json(upstream.status || 502, {
      ok: false,
      error:
        data && data.detail
          ? String(data.detail)
          : `Sailup returned HTTP ${upstream.status}.`,
      detail: data,
    });
  }

  return json(200, { ok: true, result: data });
}
