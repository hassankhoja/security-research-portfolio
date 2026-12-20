# Web Security Assessment Lab

A deliberately vulnerable Python HTTP training app for local-only practice. It demonstrates reflected XSS, IDOR, missing CSRF protection, and verbose error disclosure using synthetic data.

## Run
Python 3.10+ is required. Run: python app.py
Open http://127.0.0.1:5000. The server binds only to loopback. Never expose this app to a public network.

## Scenarios
- /search?q=... : unescaped reflection (XSS training)
- /profile/&lt;user_id&gt; : missing object-level authorization (IDOR)
- /change-email : state-changing POST without CSRF validation
- /debug-error : verbose error disclosure

All accounts and records are synthetic. See docs/remediation.md and docs/findings.md. Findings are lab examples, not real-world discoveries.
