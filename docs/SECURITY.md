# NEXUS — Security

## Three separate layers

| Layer | What it controls | Where |
|---|---|---|
| 1. Network authentication | Who can reach the server at all (LAN, Tailscale/ZeroTier/WireGuard, Cloudflare Access) | VPN/tunnel providers, firewall |
| 2. Application authentication | Who is a NEXUS user (login or API token) | `security/authentication.py` |
| 3. Administrator authorization | What a user may do (role → permissions) | `security/authorization.py` |

Being on the LAN or the tailnet grants **nothing** inside NEXUS. Every API route except `GET /api/health`
(liveness, no host details), `GET /api/auth/status` and `POST /api/auth/login` requires layer 2 and a named
permission from layer 3. An automated test enumerates every route and fails if one is reachable without login.

## Accounts

- No default account or password exists. Create the first administrator on the server:
  ```bash
  cd /opt/nexus-network/nexus
  .venv/bin/python -m security.manage create-admin            # prompts twice, input hidden
  ```
  Other commands: `reset-password USER` (forces change at next login, revokes sessions), `unlock USER`, `reset-2fa USER`, `list-users`.
- Password policy: 12–256 characters, must not contain the username, not a common/repetitive password.
- Hashing: **Argon2id** (t=2, m=46 MiB, p=1, ≈185 ms on this host). Hashes are upgraded automatically at login when
  parameters change. At most 2 hashes run concurrently to bound memory.
- Lockout: 5 consecutive failures lock the account for 15 minutes (correct password refused while locked).
  Rate limits: 20 attempts / 5 min per IP, 10 / 5 min per username (also for non-existent names).
  Clients always receive the same message for wrong user or wrong password (no user enumeration).
- The last active administrator cannot be demoted, disabled or deleted; admins cannot demote/disable/delete themselves.

## Two-factor authentication (2FA, TOTP)

Optional per user, enabled by the user in **Settings & Akun → Login 2 langkah (2FA)**. Recommended for every admin,
especially when NEXUS is reachable remotely.
- Standard TOTP (RFC 6238: SHA-1, 6 digits, 30 s) — works with Google/Microsoft Authenticator, Aegis, 2FAS, etc.
  Implemented with the Python standard library (`security/two_factor.py`); QR code drawn on the server (reportlab),
  the secret never goes to a third-party service.
- Enrolment: confirm password → scan QR (or type the key) → confirm with a first code → 10 recovery codes shown once
  (copy / download .txt / print). An unfinished enrolment expires after 15 minutes and changes nothing.
- Storage: secret AES-256-GCM encrypted (purpose bound to the user id); recovery codes (60 bits each) only as
  SHA-256 hashes, each usable once (time and IP of use recorded). Migration `008_two_factor.sql`.
- Login: a correct password returns a challenge instead of a session (valid 5 min, 5 codes, bound to the client IP,
  one open challenge per user). Codes ±1 step (±30 s) for clock drift; a step already used is refused (no replay,
  also for two parallel requests). A wrong code counts toward the normal account lockout (5 → 15 min) and the
  password step does not reset that counter, so knowing the password does not allow unlimited code guessing.
- Login with a recovery code raises a security notification ("Login memakai kode cadangan 2FA").
- Disabling 2FA or creating new recovery codes requires the password **and** a current code (or recovery code).
- Lost phone and recovery codes: an admin uses Security Center → user → **Reset 2FA** (audited `user.2fa_reset`), or
  on the server: `sudo -u nexus /opt/nexus-network/nexus/.venv/bin/python -m security.manage reset-2fa USER`.
- API tokens are not affected (they are created from a logged-in session and can be revoked).
- Audit: `auth.2fa_setup`, `auth.2fa_enable`, `auth.2fa_disable`, `auth.2fa_recovery_codes` (success and failure),
  `auth.login` detail `second_factor: totp|recovery`; login history reasons `bad_2fa`, `ok_recovery_code`.
- Not enforced per role (no "admins must use 2FA" switch yet); the Security Center user list shows who has it.

## Roles (least privilege)

| Permission | admin | operator | viewer |
|---|:-:|:-:|:-:|
| `view` (dashboards, devices, cameras, traffic, Wi‑Fi) | ✓ | ✓ | ✓ |
| `cameras.live` (snapshot, live video) | ✓ | ✓ | ✓ |
| `network.scan` (scan, Wi‑Fi rescan) | ✓ | ✓ | |
| `devices.manage`, `cameras.manage`, `notifications.manage` | ✓ | ✓ | |
| `audit.view`, `users.manage`, `firewall.manage`, `remote.manage`, `system.manage` | ✓ | | |

## Sessions and CSRF

- Session token: 256-bit random, cookie `nexus_session` with `HttpOnly`, `SameSite=Strict`, `Path=/`, and `Secure`
  when served over HTTPS (`security.secure_cookies: true` forces it). Only the SHA-256 of the token is stored.
- Expiry: 30 min idle, 12 h absolute; max 10 sessions per user. Password change revokes all other sessions;
  role change or disabling revokes all sessions **and API tokens**.
- CSRF: state-changing requests with a cookie session must send `X-CSRF-Token` (HMAC of the session token, returned
  by login and `GET /api/auth/me`) and, when the browser sends `Origin`, it must match the host.
- WebSocket `/ws`: requires a session cookie or bearer token and a same-host `Origin` (prevents cross-site WebSocket
  hijacking); re-validated every 60 s, so a revoked session is disconnected. `security.*` events are only sent to
  users with `audit.view`. Note: an open dashboard WebSocket keeps its session active.

## API tokens

For scripts or non-browser clients: `POST /api/auth/tokens` (from a logged-in session). Prefix `nxs_`, shown once,
stored hashed, role may be lower than the owner's, default expiry 90 days, revocable. Sent as
`Authorization: Bearer nxs_…`; no CSRF needed (not sent automatically by browsers).

## Secrets

- Camera passwords and stored tokens: AES-256-GCM with purpose-bound associated data (`security/encryption.py`).
- Master key: `data/secrets/master.key` (0600, folder 0700) or `NEXUS_MASTER_KEY` (base64, 32 bytes). NEXUS refuses
  to start if the key file is readable by others. **Back it up separately** from the database backups — without it
  stored camera passwords cannot be decrypted. The SQLite file itself is not fully encrypted (SQLCipher is not used);
  protect `data/` with filesystem permissions and disk encryption if required.
- Notification channel secrets (Telegram bot token, webhook URL, webhook signing secret) are stored the same way and
  are write-only through the API; channel errors are scrubbed of the token/URL before logging (`notifications/channels.py`).
- Logs and error messages pass through redaction (passwords, tokens, `rtsp://user:pass@`, Tailscale auth keys).

## HTTP hardening

Security headers on every response (CSP `default-src 'self'`, `X-Frame-Options: DENY`, `nosniff`,
`Referrer-Policy: no-referrer`, HSTS over HTTPS, `Cache-Control: no-store` on API). Request bodies limited to 1 MiB.
Global limit of 600 API requests/minute per client IP (liveness excluded).

## Audit

`audit_logs` records logins (success/failure), logouts, password changes/resets, user and token changes, device and
camera changes (changed field names only — never secret values), scans, snapshots and live-view starts, each with
user, IP and time. Separate `login_history` keeps every login attempt. Admin endpoints: `/api/security/audit`,
`/api/security/login-history`, `/api/security/summary`.

## Known limitations

- FFmpeg receives camera credentials in the RTSP URL (FFmpeg has no other way to authenticate RTSP). While a live
  view runs, the command line of that FFmpeg process is visible to other local accounts on the server via `/proc`.
  systemd `ProtectProc=` does not help (it hides other processes *from* the service, not the service from others).
  Effective mitigation is host-wide: mount `/proc` with `hidepid=invisible` (administrator decision, not done by
  NEXUS). On this server the only other interactive account is the administrator, who has sudo anyway.
- Plain HTTP over a VPN address (`proxy.vpn_listen`) is not encrypted by NEXUS; the Tailscale path uses HTTPS
  (`tailscale serve`, Let's Encrypt). Cookies get the `Secure` flag automatically on HTTPS.
- The SQLite database is not encrypted as a whole (SQLCipher not used): passwords are Argon2id hashes, camera
  passwords and tokens are AES-256-GCM encrypted with `data/secrets/master.key`; the rest (device list, history,
  audit) is plaintext, protected by file permissions (`data/` 0700, user `nexus`).
- Firewall management (device blocking via nftables, spec section 7) is not implemented — recorded limitation.
- Per-IP rate limiting sees the real client only on trusted proxy listeners; all other local processes count as
  127.0.0.1.
