# Privacy Policy for Site Guard

**Last updated:** December 25, 2026

Site Guard is an open-source browser extension that runs passive, client-side security hygiene checks on the currently active webpage when you click the extension icon and start a scan.

## Summary

**Site Guard does not collect, store, transmit, sell, or share any user data.** All analysis happens strictly inside your browser. The developer operates no servers, analytics, telemetry, or advertising services connected to this extension.

## What the Extension Accesses Locally

Site Guard uses only the `activeTab` and `scripting` permissions, and runs only when you explicitly click **Scan current page**. During a scan, the extension temporarily inspects the following information in local browser memory:

* **Active tab URL and origin** — to determine whether the page can be scanned (`http://` or `https://`), verify HTTPS transport, and check for same-origin vs. cross-origin scripts.
* **DOM elements** — to detect insecure `http://` resource references, third-party `<script>` tags missing Subresource Integrity (`integrity`) attributes, and `<meta http-equiv="Content-Security-Policy">` tags.
* **Cookie names only** — `document.cookie` is read locally solely to list cookie names and flag auth- or session-named cookies that are not marked `HttpOnly`. **Cookie values are never read, displayed, or exported.**
* **HTTP response headers (same-origin only)** — the extension sends a single same-origin `HEAD` request to the URL you are currently viewing (`cache: "no-store"`, `credentials: "same-origin"`) to inspect security headers such as `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Access-Control-Allow-Origin`.
* **Inline and same-origin scripts** — the extension reads inline executable `<script>` blocks and fetches up to 20 same-origin external scripts from the page you are viewing (using `cache: "force-cache"`, `credentials: "same-origin"`, capped at 200,000 characters per script) to scan for hardcoded secret patterns, public BaaS configuration keys, and risky client-side JavaScript patterns. Any matched secret string is masked before display. JWT-shaped strings are decoded locally in memory only to check their `role` claim (e.g., distinguishing `service_role` from `anon`).
* **Visible page text** — up to 100,000 characters of `document.body.innerText` are inspected locally using pattern matching to detect accidentally exposed stack traces or debug error output.

All network requests made during a scan go strictly to the **same origin of the webpage you are already visiting**. No request is ever sent to the developer or any third party.

## Data Storage & Retention

* Site Guard does **not** use `chrome.storage`,