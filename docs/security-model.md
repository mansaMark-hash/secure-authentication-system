# Security model and architecture

## Scope and trust boundary

Auth Lab is an educational, loopback-only single-machine web application. It protects a synthetic account from common form and session mistakes while illustrating multiple layers of authentication. A malicious local administrator, compromised browser or malicious program on the host is outside its security boundary. Do not deploy publicly.

Components:
- **Browser** displays server-rendered HTML and submits form credentials over loopback.
- **Flask** validates host headers, routes requests, checks CSRF, enforces authentication stages and provides security headers.
- **Werkzeug** handles salted scrypt password hashing and constant-time password verification.
- **PyOTP** generates TOTP values using established RFC 6238 behavior.
- **SQLite** stores account data, hashed session identifiers, throttle counters and replay counters.

No secrets are hard-coded and no external APIs are contacted at runtime.

## Authentication state diagram

```text
Anonymous -> Register -> Enrollment -> Authenticated
          -> Password verification -> Pending MFA -> Authenticated
Authenticated or pending -> Sign out -> Anonymous
Any expired session -> Anonymous
```

Users must enroll an authenticator before accessing the dashboard. A login to a not-yet-enrolled account resumes enrollment. Registration does not grant access without verifying the first code. The enrollment secret is exposed only to the pending enrollment user. Once enrolled, the setup key is no longer shown.

### Password storage
A random salt and scrypt cost parameters are encoded in the Werkzeug hash. Verification recomputes and compares; password recovery is not possible from the hash. Unknown accounts trigger dummy hash verification to reduce obvious timing differences. Login failure messages are generic. Passwords are limited to 12–128 characters and the server rejects invalid lengths, irrespective of browser validation. The lab has no password blocklist.

### Time-based codes
TOTP uses a random Base32 seed and a 30-second interval. PyOTP produces the matching value for the current, previous or next counter. A constant-time comparison and a stored last-accepted counter reject replay; a code from an older counter cannot succeed after a newer one was accepted. Verification and counter updates occur in an SQLite write transaction. A second login during the same window requires a fresh code.

### Attempt throttling
Each enrolled or enrolling account has independent failure counters for password and MFA. The fifth failure locks that factor for 60 seconds. Locked attempts do not extend the lock; after expiry the next unsuccessful attempt begins a fresh count. Success clears the factor's count. A separate 30-attempt-per-60-second bucket per socket address and action provides a second guard. This fixed-window teaching limiter is not distributed, ignores proxy headers, and does not block registration-name enumeration.

### Session protection
Opaque 256-bit random session tokens are stored as SHA-256 digests in SQLite. A per-session CSRF token is stored server-side and compared on all POST requests. Session IDs and CSRF tokens rotate on each new authentication stage and logout; replaced rows are deleted, so copied old cookies become invalid. Sessions have fixed expiries: 15 minutes anonymous, 5 minutes pending, 30 minutes authenticated. Expired rows are pruned during requests. Cookies use HttpOnly and SameSite=Strict; the Secure flag is configurable and tested but off for the intentionally HTTP loopback demo. No browser-side local storage is used.

### Defensive response and data handling
Bounded form sizes, validated usernames, bound SQL parameters, auto-escaped Jinja templates, no inline scripts, a restrictive content security policy, no-store cache directives, clickjacking protection, and no-referrer headers reduce common web risks. These controls are tested individually but no formal penetration test has been performed.

The SQLite file is created with owner-only permissions where the platform honors Unix permission bits. TOTP seeds remain in that file in plaintext to support the lab; SQLite is not encrypted. Existing database permissions are not automatically hardened. Never publish the database. The app follows a single-machine teaching model; concurrency, persistence under crashes, and high-load resource exhaustion have not been comprehensively assessed.

## Production design gaps

A real identity system needs end-to-end TLS, carefully configured trusted proxies, secure key storage, stronger and distributed abuse protection, phishing-resistant MFA (for example, WebAuthn/passkeys), recovery and reset workflows with independently verified channels, auditing and incident response, dependency maintenance, backups, deployment hardening, privacy controls, accessibility review and independent security assessment. This project is not a substitute for a mature identity provider.

## Further reading

- Werkzeug security API: https://werkzeug.palletsprojects.com/en/stable/utils/#module-werkzeug.security
- PyOTP documentation: https://pyauth.github.io/pyotp/
- Flask web security guidance: https://flask.palletsprojects.com/en/stable/web-security/
- OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- RFC 6238: https://www.rfc-editor.org/rfc/rfc6238
