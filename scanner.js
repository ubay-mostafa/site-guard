(async () => {
  const MAX_SCRIPTS = 20;
  const MAX_CHARS = 200_000;
  let scriptCachePromise = null;

  async function collectScripts() {
    const scripts = [];
    const seenUrls = new Set();
    let skippedCrossOrigin = 0;

    // 1. Inline executable JS blocks (skip JSON-LD, import maps, etc.)
    const allowedTypes = new Set(["", "text/javascript", "application/javascript", "module"]);
    for (const el of document.querySelectorAll("script:not([src])")) {
      const type = (el.getAttribute("type") || "").trim().toLowerCase();
      if (!allowedTypes.has(type)) continue;
      const code = (el.textContent || "").trim();
      if (!code) continue;
      scripts.push({ source: "inline <script>", code: code.slice(0, MAX_CHARS) });
    }

    // 2. Same-origin external scripts (from browser cache when available)
    const sameOriginUrls = [];
    for (const el of document.querySelectorAll("script[src]")) {
      let parsed;
      try {
        parsed = new URL(el.getAttribute("src"), window.location.href);
      } catch {
        continue;
      }
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") continue;
      if (parsed.origin !== window.location.origin) {
        skippedCrossOrigin++;
        continue;
      }
      if (!seenUrls.has(parsed.href)) {
        seenUrls.add(parsed.href);
        sameOriginUrls.push(parsed.href);
      }
    }

    const targets = sameOriginUrls.slice(0, MAX_SCRIPTS);
    await Promise.all(
      targets.map(async (url) => {
        try {
          const res = await fetch(url, { cache: "force-cache", credentials: "same-origin" });
          if (!res.ok) return;
          const text = await res.text();
          scripts.push({
            source: new URL(url).pathname,
            code: text.slice(0, MAX_CHARS),
          });
        } catch {
          // Ignore unreachable or blocked script fetches passively
        }
      })
    );

    return {
      scripts,
      skippedCrossOrigin,
      omittedSameOrigin: Math.max(0, sameOriginUrls.length - targets.length),
    };
  }

  const ctx = {
    getScripts() {
      if (!scriptCachePromise) scriptCachePromise = collectScripts();
      return scriptCachePromise;
    },
  };

  const rules = globalThis.SITE_GUARD_RULES || [];
  const findings = [];

  for (const rule of rules) {
    try {
      const outcome = await rule.run(ctx);
      findings.push({
        id: rule.id,
        title: rule.title,
        owasp: rule.owasp,
        fix: rule.fix || "",
        status: outcome.status,
        summary: outcome.summary,
        details: Array.isArray(outcome.details) ? outcome.details : [],
      });
    } catch (err) {
      findings.push({
        id: rule.id,
        title: rule.title,
        owasp: rule.owasp,
        fix: rule.fix || "",
        status: "error",
        summary: `Rule failed: ${err?.message || String(err)}`,
        details: [],
      });
    }
  }

  return {
    url: window.location.href,
    scannedAt: new Date().toISOString(),
    findings,
  };
})();