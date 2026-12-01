"use client";

import { useEffect, useState } from "react";

// GSM-7 default alphabet. Anything outside it makes the message Unicode,
// which carriers bill at 70 characters per segment instead of 160.
const GSM =
  "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\u001BÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà";
const gsmSet = new Set(Array.from(GSM));

function segments(text) {
  const chars = Array.from(text);
  const isUnicode = chars.some((ch) => !gsmSet.has(ch));
  const limit = isUnicode ? 70 : 160;
  const perSms = isUnicode ? 67 : 153;
  if (chars.length <= limit) return 1;
  return Math.ceil(chars.length / perSms);
}

export default function Page() {
  const [to, setTo] = useState("");
  const [from, setFrom] = useState("");
  const [body, setBody] = useState("");
  const [configured, setConfigured] = useState(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);

  useEffect(() => {
    try {
      const saved = localStorage.getItem("sms.senderId");
      if (saved) setFrom(saved);
    } catch {
      /* ignore */
    }
    fetch("/api/send")
      .then((r) => r.json())
      .then((d) => {
        setConfigured(Boolean(d && d.configured));
        if (d && d.senderId) {
          let hasSaved = false;
          try {
            hasSaved = Boolean(localStorage.getItem("sms.senderId"));
          } catch {
            /* ignore */
          }
          if (!hasSaved) setFrom(d.senderId);
        }
      })
      .catch(() => setConfigured(false));
  }, []);

  const len = Array.from(body).length;
  const seg = segments(body);

  async function onSubmit(e) {
    e.preventDefault();
    setBusy(true);
    setResult(null);
    try {
      const r = await fetch("/api/send", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ to: to.trim(), from: from.trim(), body }),
      });
      const d = await r.json();
      if (!r.ok || !d.ok) {
        setResult({
          kind: "err",
          title: "Failed to send",
          detail: (d && d.error) || `HTTP ${r.status}`,
          raw: (d && d.detail) || d,
        });
      } else {
        const msg = (d.result && d.result.messages && d.result.messages[0]) || {};
        try {
          localStorage.setItem("sms.senderId", from.trim());
        } catch {
          /* ignore */
        }
        setResult({
          kind: "ok",
          title: "Accepted by Sailup",
          detail: `Status: ${msg.delivery_status || msg.status || "queued"} · Quantity: ${
            msg.quantity || (d.result && d.result.total_quantity) || 1
          }`,
          raw: d.result,
        });
      }
    } catch (err) {
      setResult({
        kind: "err",
        title: "Network error",
        detail: String((err && err.message) || err),
        raw: null,
      });
    } finally {
      setBusy(false);
    }
  }

  const badge = () => {
    if (configured === null) {
      return (
        <span className="badge">
          <span className="dot" />
          Checking configuration…
        </span>
      );
    }
    if (configured) {
      return (
        <span className="badge ok">
          <span className="dot" />
          Sailup connected
        </span>
      );
    }
    return (
      <span className="badge err">
        <span className="dot" />
        API key not set on server
      </span>
    );
  };

  return (
    <div className="wrap">
      <header>
        <div className="logo">✈</div>
        <h1>SMS Sender</h1>
        <p className="sub">Send texts to any MTN, Telecel or AirtelTigo number in Ghana via Sailup.</p>
      </header>

      <div className="card">
        <div style={{ textAlign: "center" }}>{badge()}</div>

        <form onSubmit={onSubmit}>
          <div className="field">
            <label htmlFor="to">Recipient number</label>
            <input
              id="to"
              name="to"
              type="tel"
              placeholder="020 123 4567 or +233 20 123 4567"
              autoComplete="off"
              value={to}
              onChange={(e) => setTo(e.target.value)}
            />
            <div className="hint">
              Ghana numbers only. Local (0…) and international (+233…) formats both work.
            </div>
          </div>

          <div className="field">
            <label htmlFor="from">Sender ID</label>
            <input
              id="from"
              name="from"
              type="text"
              maxLength={11}
              placeholder="e.g. MYBRAND"
              autoComplete="off"
              value={from}
              onChange={(e) => setFrom(e.target.value)}
            />
            <div className="hint">
              Must be a sender ID registered and approved in your Sailup dashboard (3–11 characters).
            </div>
          </div>

          <div className="field">
            <label htmlFor="body">Message</label>
            <textarea
              id="body"
              name="body"
              placeholder="Type your message…"
              value={body}
              onChange={(e) => setBody(e.target.value)}
            />
            <div className={"counter" + (len > 160 ? " warn" : "")}>
              {len} / 160 · {seg} segment{seg > 1 ? "s" : ""}
              {seg > 1 ? ` · ₵${(0.02 * seg).toFixed(2)}` : ""}
            </div>
          </div>

          <button type="submit" disabled={busy}>
            {busy ? "Sending…" : "Send SMS"}
          </button>
        </form>

        {result && (
          <div className={"result show " + result.kind}>
            <div className="title">{result.title}</div>
            <div>{result.detail}</div>
            {result.raw ? <pre>{JSON.stringify(result.raw, null, 2)}</pre> : null}
          </div>
        )}
      </div>

      <footer>
        Powered by <strong>Sailup</strong> · ₵0.02 per segment
        <br />
        Your API key is stored as <code>SAILUP_API_KEY</code> in Vercel environment variables and never
        reaches the browser.
      </footer>
    </div>
  );
}
