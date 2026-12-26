# Guided demo and exercises

Prepare a disposable lab database and a fictional password. Never use a real password or share the displayed setup key.

## Five-minute demonstration

1. Start the app and explain the trust boundary: loopback only, no external calls.
2. Create a fictional account and manually enroll an authenticator. Explain why a password alone cannot reach the dashboard.
3. Sign out, then log in. Show the pending MFA screen. Wait for a fresh TOTP code and complete sign-in.
4. Sign out again; visit the protected dashboard directly. It redirects to sign-in.
5. Run the 19 automated tests and explain one failure case, such as replayed TOTP or session rotation.

## Study prompts

1. Find `generate_password_hash` and `check_password_hash` in the source. Why is a salted, deliberately expensive hash better than storing raw passwords or using SHA-256 alone?
2. Trace the session stage in `start_session`, `login` and `verify_factor`. Why does replacing a token reduce session fixation?
3. Explain why the server records a TOTP counter and not a list of all previously seen six-digit strings.
4. Locate the failure counters, try five incorrect codes against **your own fictional lab account**, and observe the 60-second lock. Explain the denial-of-service tradeoff.
5. Modify a local copy of one test case to prove that a missing CSRF token fails. Do not remove protections from the application.
6. Compare the headers returned for `/login` with the controls listed in the security model.
7. Sketch how an identity provider with passkeys, TLS, secure recovery and protected secrets would differ from this design.

## Cleanup

Stop the server. If the fictional account is no longer needed and you have confirmed the file belongs to this disposable lab, delete its specific SQLite database using your file manager. Remove the associated authenticator entry. Do not delete unrelated databases.

## Interview preparation

Be clear about AI assistance and what you personally tested or modified. Describe the controls and limitations, not just the interface. A suitable summary is: “Auth Lab is an AI-assisted educational prototype that I reviewed and tested to understand password hashing, TOTP MFA, CSRF and server-side sessions.” Use that wording only after actually reviewing and testing it yourself.
