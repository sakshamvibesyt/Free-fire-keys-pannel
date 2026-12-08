# DRAMA KEY MANAGER

Standalone Flask + MongoDB key-management panel with a cyberpunk dark UI and a separate Telegram control bot. This repository contains only the key manager; it does not include SEM Hosting Bot files.

## Deploy to Render
1. Create a new **private** GitHub repository and upload the contents of this folder.
2. In Render choose **New → Web Service** and connect the repository.
3. Build command: `pip install -r requirements.txt`
4. Start command: `gunicorn bot:app --bind 0.0.0.0:$PORT --workers 1 --threads 8 --timeout 120`
5. Health check path: `/health`
6. Add environment variables from `.env.example` in Render. Do not upload `.env` to GitHub.
7. Use one web instance and one Gunicorn worker because the Telegram long-polling bot runs in a background thread. Use an always-on instance for reliable Telegram polling.

## Login approval flow
- `PANEL_USERNAME` + `PANEL_PASSWORD` is the owner account and logs in directly.
- The owner creates additional admin accounts from **Access Control**.
- When an additional admin logs in with valid credentials, the browser waits on a pending screen.
- The owner sees the login request on the dashboard and approves or rejects it. Approval grants that browser session access.
- Admin accounts can manage keys. Only the owner can create/disable admin accounts and approve logins.

## Key management
- Durations: `30m`, `2h`, `4h`, `6h`, `12h`, `1d`, `7d`, `1w`, `1mo`, `1y`, `lifetime`, or custom supported duration.
- Device limit: any positive integer; `0` means unlimited.
- Verification endpoint: `POST /api/v1/keys/verify` JSON `{ "key": "DRAMA-...", "device_id": "stable-random-id", "device_name": "Pixel 9", "app_version": "1.0" }`.
- The API stores only a SHA-256 hash of each key. Device IDs should be random app-generated identifiers, not IMEI, serial number, MAC address, or other hardware identifiers.

## Telegram commands
Set `DRAMA_TELEGRAM_BOT_TOKEN` and comma-separated numeric IDs in `DRAMA_ADMIN_IDS`.
- `/newkey 2h 1`
- `/newkey 6h 0` (unlimited devices)
- `/keys`
- `/revoke DRAMA-...`

## Environment variables
See `.env.example`. MongoDB Atlas network access must allow the Render service to connect. Use a strong unique `SECRET_KEY` and owner password. Never commit real secrets.

## Security notes
- Login attempts by secondary users require owner approval; approval is per browser login session.
- Use HTTPS and keep `COOKIE_SECURE=true` in production.
- Approximate IP location is optional, third-party, and disabled by default.
- The API endpoint is intended for integration with an app you own or are authorized to modify. It is not an anti-cheat bypass or a method to evade another app's security.
- This is a starter project. Test in a staging Render service and verify MongoDB, Telegram polling, approval flow, and Android client integration before production use.
