# Site Guard

A small, local Chrome extension (Manifest V3) that runs passive security checks on whatever tab you're viewing.

I made it as a quick sanity check before deploying sites, especially ones built with AI tools, where it's easy to forget security headers, leave a debug error on screen, or accidentally leak a key into client-side JS.

## What it checks

All 8 checks are mapped to OWASP Top 10:2025 categories and run strictly when you click the icon:

- **HTTPS transport** — flags unencrypted HTTP pages (treats `localhost` as info).
- **Mixed content** — catches hardcoded `http://` scripts, images, iframes, or links on HTTPS pages.
- **Missing SRI** — flags third-party `<script>` tags without an `integrity` attribute.
- **Cookies exposed to JS** — lists cookie *names only* (never values) to spot auth/session-named cookies missing `HttpOnly`.
- **Security headers** — checks `CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options` / `frame-ancestors`, `Referrer-Policy`, and wildcard CORS via a same-origin `HEAD` request.
- **Secrets & BaaS keys** — scans inline and same-origin scripts (up to 20 files) for hardcoded secret patterns (masked before display) and public Supabase/Firebase keys that need RLS/rule checks.
- **Risky JS patterns** — flags `ws://`, `postMessage` listeners without `.origin` checks, and common DOM/eval sinks along with the file they appeared in.
- **Debug traces** — looks for visible stack traces or framework error overlays in the page text.

After scanning, you can hit **Copy Fix Prompt** to paste the findings straight into your editor/AI assistant, or **Download .md** to save the report locally.

## Install locally

1. Clone or download this repo.
2. Open `chrome://extensions` and turn on **Developer mode**.
3. Click **Load unpacked** and select the project folder.
4. Pin **Site Guard**, open an `http://` or `https://` page, and click **Scan current page**.

## Privacy & limitations

- **100% local:** only requests `activeTab` and `scripting`. No backend, no tracking, no stored history, and no requests sent outside the site you're already visiting. Details in [PRIVACY.md](./PRIVACY.md).
- **Passive only:** it doesn't send attack payloads, read cross-origin scripts, or test server-side logic (like SQL injection, SSRF, broken auth, or whether your database rules actually block access). Treat it as a fast hygiene check, not a pentest.