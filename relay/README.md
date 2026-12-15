<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# nutus wake relay

Wakes phones running the Google build (`gms`) of the nutus app through
Firebase Cloud Messaging (`protocol/ntfy.md`, "Other push addresses").
The laptop calls `POST /wake` with `{"token": "<FCM token>"}`; the relay
sends that phone an empty, high-priority data message, `{"nutus":
"wake"}`. Requests themselves never pass through here: they wait on ntfy,
encrypted end to end.

- Stores nothing. Sees which tokens are woken, when, and from which IP.
- Rate limits: 20 wakes a minute per token, 60 per client IP.
- Answers: 204 sent, 400 bad input, 410 token unknown to Firebase (the
  laptop asks the user to reconnect over Bluetooth), 429 rate limited, 502
  Firebase failed, 503 not configured.

## Deploy your own

Each Firebase project needs its own relay: a phone build reports the relay
of its project (`WAKE_RELAY` in `android/app/build.gradle.kts`).

```sh
cd relay
npm ci
npx wrangler login
npx wrangler deploy
# The Firebase service-account key (Project settings → Service accounts),
# never committed:
npx wrangler secret put FCM_SERVICE_ACCOUNT < /path/to/service-account.json
```

Cloudflare's free plan is enough for personal use.
