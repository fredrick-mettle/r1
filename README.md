# SMS Sender · Ghana

A tiny web app that sends SMS messages to any Ghana number (MTN, Telecel, AirtelTigo) through the [Sailup](https://www.sailup.io/) API.

## How it works

- `index.html` — the sender UI (static, no build step).
- `api/send.js` — a Vercel serverless function that forwards the request to Sailup. The API key stays on the server; it is never exposed to the browser.

```
browser ──POST /api/send──▶ Vercel function ──POST /v1/sms/──▶ Sailup ──▶ carrier
```

## Setup

1. Create a free account at [sailup.io](https://www.sailup.io/auth/signup) and top up SMS credits (₵0.02 per segment).
2. In your Sailup project, register a **sender ID** (3–11 characters) and wait for it to be approved.
3. Generate an **API key** (it starts with `sailup_`).
4. Deploy this project to Vercel and add the environment variables:

   | Variable            | Required | Description                                  |
   | ------------------- | -------- | -------------------------------------------- |
   | `SAILUP_API_KEY`    | yes      | Your Sailup API key                          |
   | `SAILUP_SENDER_ID`  | no       | Default sender ID, used if the form leaves it blank |

5. Open the deployed URL, enter a number (`020 123 4567` or `+233 20 123 4567`), pick the sender ID, and send.

## API

**`POST /api/send`**

```json
{ "to": "+233201234567", "from": "MYBRAND", "body": "Hello from Sail!" }
```

Success (`202` from Sailup, surfaced as `200` here):

```json
{
  "ok": true,
  "result": {
    "count": 1,
    "total_quantity": 1,
    "messages": [
      { "id": "58cf292d-…", "to": ["+233201234567"], "sender": "MYBRAND",
        "body": "Hello from Sail!", "quantity": 1,
        "status": "queued", "delivery_status": "pending" }
    ]
  }
}
```

**`GET /api/send`** — returns `{ configured, senderId }` so the UI can show whether the key is set.

## Notes

- Ghana numbers are normalised to E.164 (`0201234567` → `+233201234567`).
- Messages over 160 GSM-7 characters (or 70 with Unicode/emoji) are billed as multiple segments.
- Delivery status starts as `pending` and updates when the carrier reports back; check it in the Sailup dashboard.
