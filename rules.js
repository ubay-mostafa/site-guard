globalThis.SG_MASK = (val) =>
  val.length <= 10 ? "[redacted]" : `${val.slice(0, 6)}...${val.slice(-3)}`;

globalThis.SG_DECODE_JWT = (token) => {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    return JSON.parse(atob(padded));
  } catch {
    return null;
  }
};

globalThis.SITE_GUARD_RULES = [
  {
    id: "https-check",
    title: "HTTPS Transport",
    owasp: "A04:2025 - Cryptographic Failures",
    fix: "Serve the site over HTTPS only and redirect all HTTP traffic to HTTPS with a 301/308 redirect.",
    run() {
      const { protocol, hostname } = window.location;
      if (protocol === "https:") {
        return { status: "pass", summary: "Page is served over HTTPS.", details: [] };
      }
      if (hostname === "localhost" || hostname === "127.0.0.1") {
        return {
          status: "info",
          summary: "Running on local HTTP (expected during development).",
          details: ["Verify HTTPS is enforced once deployed."],
        };
      }
      return {
        status: "fail",
        summary: "Page is served over unencrypted HTTP.",
        details: [`Current origin: ${window.location.origin}`],
      };
    },
  },
  {
    id: "mixed-content",
    title: "Mixed Content (DOM)",
    owasp: "A04:2025 - Cryptographic Failures",
    fix: "Update all http:// script, image, iframe, and stylesheet URLs to https:// or relative paths.",
    run() {
      if (window.location.protocol !== "https:") {
        return {
          status: "info",
          summary: "Skipped on non-HTTPS page.",
          details: [],
        };
      }
      const insecure = [];
      const els = document.querySelectorAll("script[src], img[src], iframe[src], link[href]");
      for (const el of els) {
        const raw = (el.getAttribute("src") || el.getAttribute("href") || "").trim();
        if (raw.toLowerCase().startsWith("http://")) {
          insecure.push(`<${el.tagName.toLowerCase()}> ${raw}`);
        }
      }
      if (insecure.length === 0) {
        return {
          status: "pass",
          summary: "No hardcoded http:// resource URLs found in current DOM.",
          details: [],
        };
      }
      return {
        status: "warn",
        summary: `Found ${insecure.length} insecure http:// reference(s).`,
        details: insecure.slice(0, 5),
      };
    },
  },
  {
    id: "missing-sri",
    title: "Subresource Integrity (SRI)",
    owasp: "A08:2025 - Software or Data Integrity Failures",
    fix: "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\" to static third-party CDN <script> tags, or self-host the library. Leave dynamic tag/consent scripts untouched if they update automatically.",
    run() {
      const missing = [];
      for (const script of document.querySelectorAll("script[src]")) {
        const raw = script.getAttribute("src");
        let parsed;
        try {
          parsed = new URL(raw, window.location.href);
        } catch {
          continue;
        }
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") continue;
        if (parsed.origin === window.location.origin) continue;
        if (!script.getAttribute("integrity")?.trim()) {
          missing.push(`${parsed.origin}${parsed.pathname}`);
        }
      }
      if (missing.length === 0) {
        return {
          status: "pass",
          summary: "All third-party scripts have SRI or none are loaded.",
          details: [],
        };
      }
      return {
        status: "warn",
        summary: `${missing.length} third-party script(s) lack an integrity attribute.`,
        details: [
          ...missing.slice(0, 5),
          ...(missing.length > 5 ? [`...and ${missing.length - 5} more.`] : []),
          "Note: static CDN libs should use SRI; dynamic analytics/tag scripts often cannot.",
        ],
      };
    },
  },
  {
    id: "js-accessible-cookies",
    title: "Cookies Exposed to JavaScript",
    owasp: "A07:2025 - Authentication Failures",
    fix: "Set HttpOnly, Secure, and SameSite=Lax (or Strict) on any cookie storing session IDs or auth tokens. Ignore analytics/preference cookies that legitimately need client-side access.",
    run() {
      if (!document.cookie.trim()) {
        return {
          status: "pass",
          summary: "No cookies are readable via document.cookie.",
          details: [],
        };
      }
      const names = document.cookie
        .split(";")
        .map((c) => c.split("=")[0].trim())
        .filter(Boolean);

      const authLike = names.filter((n) => /(session|sess|sid|auth|token|jwt)/i.test(n));
      if (authLike.length > 0) {
        return {
          status: "warn",
          summary: `${authLike.length} session/auth-named cookie(s) are missing HttpOnly.`,
          details: [
            `Flagged names: ${authLike.join(", ")}`,
            "If these hold credentials or session IDs, set HttpOnly (cookie values are never read).",
          ],
        };
      }
      return {
        status: "info",
        summary: `${names.length} non-auth cookie(s) readable by JS (normal for preferences/analytics).`,
        details: [`Names: ${names.slice(0, 8).join(", ")}${names.length > 8 ? "..." : ""}`],
      };
    },
  },
  {
    id: "security-headers",
    title: "HTTP Security Headers",
    owasp: "A02:2025 - Security Misconfiguration",
    fix: "Configure your server, CDN, or hosting headers (e.g., vercel.json / netlify.toml / nginx) to send Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options: nosniff, frame-ancestors/X-Frame-Options, and Referrer-Policy: strict-origin-when-cross-origin.",
    async run() {
      let res;
      try {
        res = await fetch(window.location.href, {
          method: "HEAD",
          cache: "no-store",
          credentials: "same-origin",
        });
      } catch {
        return {
          status: "info",
          summary: "Could not read response headers via same-origin HEAD.",
          details: ["Server or network blocked the passive HEAD request."],
        };
      }

      if (!res.ok) {
        return {
          status: "info",
          summary: `HEAD request returned HTTP ${res.status}; headers skipped.`,
          details: ["Some sites reject HEAD requests (e.g., 405 Method Not Allowed)."],
        };
      }

      const h = res.headers;
      const csp = h.get("content-security-policy") || "";
      const metaCsp = document.querySelector('meta[http-equiv="Content-Security-Policy" i]');
      const hsts = h.get("strict-transport-security");
      const xcto = h.get("x-content-type-options");
      const xfo = h.get("x-frame-options");
      const refPol = h.get("referrer-policy");
      const acao = h.get("access-control-allow-origin");

      const missing = [];
      const notes = [];

      if (!csp && !metaCsp) {
        missing.push("Content-Security-Policy (helps limit XSS & unauthorized script origins)");
      } else if (!csp && metaCsp) {
        notes.push("CSP is set via <meta> tag rather than HTTP header (frame-ancestors won't apply).");
      }

      if (window.location.protocol === "https:" && !hsts) {
        missing.push("Strict-Transport-Security (HSTS)");
      }
      if (!xcto || xcto.toLowerCase().trim() !== "nosniff") {
        missing.push("X-Content-Type-Options: nosniff");
      }
      if (!xfo && !/frame-ancestors/i.test(csp)) {
        missing.push("X-Frame-Options or CSP frame-ancestors (clickjacking protection)");
      }
      if (!refPol) {
        notes.push("Referrer-Policy not set (browser default applies).");
      }
      if (acao === "*") {
        notes.push("Wildcard Access-Control-Allow-Origin: * on this document (check API routes too).");
      }

      if (missing.length === 0) {
        return {
          status: notes.length > 0 ? "info" : "pass",
          summary: "Core response security headers are present.",
          details: notes,
        };
      }
      return {
        status: "warn",
        summary: `Missing ${missing.length} recommended security header(s).`,
        details: [...missing, ...notes],
      };
    },
  },
  {
    id: "leaked-secrets",
    title: "Secrets & BaaS Config Smells",
    owasp: "A01:2025 / A02:2025 - Access Control & Misconfig",
    fix: "Revoke and rotate any exposed private/admin key immediately, move secret calls to server-side routes using environment variables, and for public Supabase/Firebase client keys confirm Row Level Security (RLS) / security rules restrict every table.",
    async run(ctx) {
      const { scripts, skippedCrossOrigin, omittedSameOrigin } = await ctx.getScripts();
      const critical = [];
      const infos = [];

      const secretPatterns = [
        { label: "Private key block", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g },
        { label: "Stripe live secret key", re: /\bsk_live_[A-Za-z0-9]{16,}\b/g },
        { label: "OpenAI-style secret key", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g },
        { label: "AWS access key ID", re: /\bAKIA[0-9A-Z]{16}\b/g },
      ];
      const jwtRe = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
      const gKeyRe = /\bAIza[0-9A-Za-z_-]{35}\b/;

      for (const { source, code } of scripts) {
        for (const p of secretPatterns) {
          const matches = code.match(p.re);
          if (matches) {
            critical.push(`${p.label} in ${source} (${globalThis.SG_MASK(matches[0])})`);
          }
        }
        const jwts = code.match(jwtRe) || [];
        for (const tok of jwts.slice(0, 5)) {
          const payload = globalThis.SG_DECODE_JWT(tok);
          if (!payload) continue;
          if (payload.role === "service_role") {
            critical.push(`Supabase service_role JWT in ${source} (${globalThis.SG_MASK(tok)})`);
          } else if (payload.role === "anon" && /supabase/i.test(JSON.stringify(payload))) {
            infos.push(`Supabase anon key in ${source} (public by design — verify RLS is enabled).`);
          }
        }
        if (gKeyRe.test(code)) {
          infos.push(`Google/Firebase API key (AIza...) in ${source} (verify referrer restrictions & DB rules).`);
        }
      }

      const scopeNote =
        `Scanned ${scripts.length} inline/same-origin script(s)` +
        (skippedCrossOrigin ? `; skipped ${skippedCrossOrigin} cross-origin` : "") +
        (omittedSameOrigin ? `; capped ${omittedSameOrigin} extra` : "") +
        ".";

      if (critical.length > 0) {
        return {
          status: "fail",
          summary: `Found ${critical.length} potential hardcoded secret(s) in client JS.`,
          details: [...new Set(critical)]
            .slice(0, 6)
            .concat([...new Set(infos)].slice(0, 3), scopeNote),
        };
      }
      if (infos.length > 0) {
        return {
          status: "info",
          summary: "Public BaaS/API config key(s) detected — verify backend access rules.",
          details: [...new Set(infos)].slice(0, 5).concat(scopeNote),
        };
      }
      return {
        status: "pass",
        summary: "No obvious leaked secret patterns found in scanned JS.",
        details: [scopeNote],
      };
    },
  },
  {
    id: "risky-js-patterns",
    title: "Risky Client-Side JS Patterns",
    owasp: "A05:2025 - Injection",
    fix: "Switch ws:// to wss://, validate event.origin strictly inside postMessage listeners, avoid eval()/new Function(), and sanitize untrusted HTML (e.g., DOMPurify) or use textContent instead of innerHTML/dangerouslySetInnerHTML.",
    async run(ctx) {
      const { scripts } = await ctx.getScripts();
      const warnings = [];
      const sinkMap = new Map();

      const sinkChecks = [
        { label: "innerHTML/outerHTML assignment", re: /\.(?:innerHTML|outerHTML)\s*=(?!=)/ },
        { label: "document.write()", re: /\bdocument\.write\s*\(/ },
        { label: "dangerouslySetInnerHTML", re: /\bdangerouslySetInnerHTML\b/ },
        { label: "eval() / new Function()", re: /\beval\s*\(|\bnew\s+Function\s*\(/ },
      ];

      for (const { source, code } of scripts) {
        if (/ws:\/\/(?!localhost\b|127\.0\.0\.1\b)[\w.-]+/i.test(code)) {
          warnings.push(`Unencrypted ws:// URL in ${source} (use wss://).`);
        }
        const listensPostMsg = /addEventListener\s*\(\s*["']message["']|\.onmessage\s*=/.test(code);
        if (listensPostMsg && !/\.origin\b/.test(code)) {
          warnings.push(`postMessage listener without obvious .origin check in ${source}.`);
        }
        for (const s of sinkChecks) {
          if (s.re.test(code)) {
            if (!sinkMap.has(s.label)) sinkMap.set(s.label, new Set());
            sinkMap.get(s.label).add(source);
          }
        }
      }

      const details = [...warnings.slice(0, 4)];
      for (const [label, sources] of sinkMap.entries()) {
        const list = [...sources];
        const sample = list.slice(0, 2).join(", ");
        const extra = list.length > 2 ? ` +${list.length - 2} more` : "";
        details.push(`Sink seen: ${label} (${sample}${extra}).`);
      }

      if (warnings.length > 0) {
        return {
          status: "warn",
          summary: `${warnings.length} risky JS pattern(s) warrant review.`,
          details,
        };
      }
      if (sinkMap.size > 0) {
        return {
          status: "info",
          summary: "DOM/dynamic JS sinks present (common in frameworks; confirm input is sanitized).",
          details,
        };
      }
      return {
        status: "pass",
        summary: "No risky client-side JS patterns flagged in scanned scripts.",
        details: [],
      };
    },
  },
  {
    id: "debug-traces",
    title: "Exposed Errors & Debug Traces",
    owasp: "A10:2025 - Mishandling of Exceptional Conditions",
    fix: "Disable debug mode and verbose stack traces in production; log full errors server-side and return generic user-facing error messages/pages.",
    run() {
      const text = (document.body?.innerText || "").slice(0, 100_000);
      const signatures = [
        { label: "Python traceback", re: /Traceback \(most recent call last\):/ },
        { label: "JS stack frame", re: /\bat\s+[\w$.<>]+\s*\([^)]*:\d+:\d+\)/ },
        { label: "SQLSTATE error", re: /SQLSTATE\[[0-9A-Z]{5}\]/ },
        { label: "Next.js runtime error overlay", re: /Unhandled Runtime Error/ },
        { label: "PHP fatal error", re: /Fatal error:[^\n]{0,120}on line \d+/i },
      ];
      const hits = signatures.filter((s) => s.re.test(text)).map((s) => s.label);
      if (hits.length === 0) {
        return {
          status: "pass",
          summary: "No visible stack traces or debug error banners detected.",
          details: [],
        };
      }
      return {
        status: "warn",
        summary: `Possible error/debug output visible (${hits.length} match(es)).`,
        details: [
          `Matched: ${hits.join(", ")}`,
          "Ignore on docs/forums/tutorials showing example error logs.",
        ],
      };
    },
  },
];