export type FindingSeverity = "pass" | "warn" | "fail";

export interface HeaderFinding {
  id: string;
  header: string;
  status: FindingSeverity;
  scoreDelta: number;
  value: string | null;
  summary: string;
  recommendation: string;
}

export interface AuditReport {
  score: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
  parsedCount: number;
  findings: HeaderFinding[];
  passedCount: number;
  warningCount: number;
  failedCount: number;
}

export type SnippetTarget = "nginx" | "nextjs" | "express";

export function parseRawHeaders(raw: string): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("HTTP/")) continue;
    const colonIdx = trimmed.indexOf(":");
    if (colonIdx <= 0) continue;
    const name = trimmed.slice(0, colonIdx).trim().toLowerCase();
    const value = trimmed.slice(colonIdx + 1).trim();
    if (!name) continue;
    headers[name] = headers[name] ? `${headers[name]}; ${value}` : value;
  }
  return headers;
}

export function gradeFromScore(score: number): AuditReport["grade"] {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 70) return "B";
  if (score >= 55) return "C";
  if (score >= 40) return "D";
  return "F";
}

export function auditSecurityHeaders(raw: string): AuditReport {
  const headers = parseRawHeaders(raw);
  const findings: HeaderFinding[] = [];
  let score = 100;

  // 1. Strict-Transport-Security (HSTS)
  const hsts = headers["strict-transport-security"] ?? null;
  if (!hsts) {
    score -= 20;
    findings.push({
      id: "hsts",
      header: "Strict-Transport-Security",
      status: "fail",
      scoreDelta: -20,
      value: null,
      summary: "Missing HSTS allows protocol downgrade and cookie hijacking.",
      recommendation: "Add `max-age=31536000; includeSubDomains; preload`.",
    });
  } else {
    const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    if (maxAge < 15552000) {
      score -= 8;
      findings.push({
        id: "hsts",
        header: "Strict-Transport-Security",
        status: "warn",
        scoreDelta: -8,
        value: hsts,
        summary: "HSTS max-age is shorter than the recommended 6–12 months.",
        recommendation: "Increase `max-age` to at least `31536000` with `includeSubDomains`.",
      });
    } else {
      findings.push({
        id: "hsts",
        header: "Strict-Transport-Security",
        status: "pass",
        scoreDelta: 0,
        value: hsts,
        summary: "Strong HSTS policy enforced over HTTPS.",
        recommendation: "Maintain `includeSubDomains` and consider HSTS preload.",
      });
    }
  }

  // 2. Content-Security-Policy (CSP)
  const csp = headers["content-security-policy"] ?? null;
  if (!csp) {
    score -= 25;
    findings.push({
      id: "csp",
      header: "Content-Security-Policy",
      status: "fail",
      scoreDelta: -25,
      value: null,
      summary: "No CSP defined; application lacks defense-in-depth against XSS.",
      recommendation: "Define `default-src 'self'; object-src 'none'; frame-ancestors 'none'`.",
    });
  } else if (csp.includes("'unsafe-inline'") || csp.includes("'unsafe-eval'")) {
    score -= 10;
    findings.push({
      id: "csp",
      header: "Content-Security-Policy",
      status: "warn",
      scoreDelta: -10,
      value: csp,
      summary: "CSP permits `'unsafe-inline'` or `'unsafe-eval'`, weakening XSS protection.",
      recommendation: "Replace unsafe directives with cryptographic nonces or SHA-256 hashes.",
    });
  } else {
    findings.push({
      id: "csp",
      header: "Content-Security-Policy",
      status: "pass",
      scoreDelta: 0,
      value: csp,
      summary: "Strict CSP detected without unsafe inline/eval directives.",
      recommendation: "Review `script-src` and `connect-src` regularly during releases.",
    });
  }

  // 3. X-Content-Type-Options
  const xcto = headers["x-content-type-options"] ?? null;
  if (xcto?.toLowerCase() === "nosniff") {
    findings.push({
      id: "xcto",
      header: "X-Content-Type-Options",
      status: "pass",
      scoreDelta: 0,
      value: xcto,
      summary: "MIME-sniffing protection (`nosniff`) is properly configured.",
      recommendation: "No change required.",
    });
  } else {
    score -= 10;
    findings.push({
      id: "xcto",
      header: "X-Content-Type-Options",
      status: "fail",
      scoreDelta: -10,
      value: xcto,
      summary: "Missing or invalid `nosniff` exposes assets to MIME confusion.",
      recommendation: "Set `X-Content-Type-Options: nosniff`.",
    });
  }

  // 4. Clickjacking protection (X-Frame-Options or CSP frame-ancestors)
  const xfo = headers["x-frame-options"] ?? null;
  const hasFrameAncestors = Boolean(csp && /frame-ancestors\s+/i.test(csp));
  if (hasFrameAncestors || (xfo && /^(deny|sameorigin)$/i.test(xfo))) {
    findings.push({
      id: "clickjacking",
      header: "X-Frame-Options / frame-ancestors",
      status: "pass",
      scoreDelta: 0,
      value: xfo ?? "CSP frame-ancestors",
      summary: "Clickjacking protection is actively enforced.",
      recommendation: "Prefer CSP `frame-ancestors 'none'` alongside `X-Frame-Options: DENY`.",
    });
  } else {
    score -= 10;
    findings.push({
      id: "clickjacking",
      header: "X-Frame-Options / frame-ancestors",
      status: "fail",
      scoreDelta: -10,
      value: xfo,
      summary: "Missing clickjacking defense allows third-party iframe embedding.",
      recommendation: "Set `X-Frame-Options: DENY` and CSP `frame-ancestors 'none'`.",
    });
  }

  // 5. Referrer-Policy
  const refPolicy = headers["referrer-policy"] ?? null;
  const strongRef = new Set([
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
  ]);
  if (refPolicy && strongRef.has(refPolicy.toLowerCase())) {
    findings.push({
      id: "referrer",
      header: "Referrer-Policy",
      status: "pass",
      scoreDelta: 0,
      value: refPolicy,
      summary: "Privacy-preserving Referrer-Policy is active.",
      recommendation: "No change required.",
    });
  } else {
    score -= 10;
    findings.push({
      id: "referrer",
      header: "Referrer-Policy",
      status: refPolicy ? "warn" : "fail",
      scoreDelta: -10,
      value: refPolicy,
      summary: "Weak or missing Referrer-Policy may leak sensitive URLs to third parties.",
      recommendation: "Set `Referrer-Policy: strict-origin-when-cross-origin`.",
    });
  }

  // 6. Permissions-Policy
  const permPolicy = headers["permissions-policy"] ?? null;
  if (permPolicy) {
    findings.push({
      id: "permissions",
      header: "Permissions-Policy",
      status: "pass",
      scoreDelta: 0,
      value: permPolicy,
      summary: "Browser feature surface is restricted via Permissions-Policy.",
      recommendation: "Disable unused APIs (`camera=()`, `microphone=()`, `geolocation=()`).",
    });
  } else {
    score -= 10;
    findings.push({
      id: "permissions",
      header: "Permissions-Policy",
      status: "warn",
      scoreDelta: -10,
      value: null,
      summary: "Permissions-Policy is absent; browser features are not explicitly constrained.",
      recommendation: "Set `Permissions-Policy: camera=(), microphone=(), geolocation=()`.",
    });
  }

  // 7. Cross-Origin-Opener-Policy (COOP)
  const coop = headers["cross-origin-opener-policy"] ?? null;
  if (coop && /same-origin/i.test(coop)) {
    findings.push({
      id: "coop",
      header: "Cross-Origin-Opener-Policy",
      status: "pass",
      scoreDelta: 0,
      value: coop,
      summary: "Process isolation via COOP (`same-origin`) is configured.",
      recommendation: "No change required.",
    });
  } else {
    score -= 5;
    findings.push({
      id: "coop",
      header: "Cross-Origin-Opener-Policy",
      status: "warn",
      scoreDelta: -5,
      value: coop,
      summary: "Missing COOP leaves browsing context groups shared across origins.",
      recommendation: "Set `Cross-Origin-Opener-Policy: same-origin`.",
    });
  }

  // 8. Information Disclosure (`Server`, `X-Powered-By`)
  const leaked: string[] = [];
  if (headers["x-powered-by"]) leaked.push(`X-Powered-By: ${headers["x-powered-by"]}`);
  if (headers["server"] && /\d+\.\d+/.test(headers["server"])) {
    leaked.push(`Server: ${headers["server"]}`);
  }
  if (leaked.length > 0) {
    score -= 10;
    findings.push({
      id: "disclosure",
      header: "Server / X-Powered-By",
      status: "warn",
      scoreDelta: -10,
      value: leaked.join(" | "),
      summary: "Response headers disclose framework or server version fingerprints.",
      recommendation: "Strip `X-Powered-By` and disable `server_tokens` in production.",
    });
  } else {
    findings.push({
      id: "disclosure",
      header: "Server / X-Powered-By",
      status: "pass",
      scoreDelta: 0,
      value: "Minimized",
      summary: "No version-fingerprinting headers detected.",
      recommendation: "Keep framework banners disabled in reverse proxy configs.",
    });
  }

  const clamped = Math.max(0, Math.min(100, score));
  return {
    score: clamped,
    grade: gradeFromScore(clamped),
    parsedCount: Object.keys(headers).length,
    findings,
    passedCount: findings.filter((f) => f.status === "pass").length,
    warningCount: findings.filter((f) => f.status === "warn").length,
    failedCount: findings.filter((f) => f.status === "fail").length,
  };
}

export function generateRemediationSnippet(target: SnippetTarget): string {
  if (target === "nginx") {
    return [
      "server_tokens off;",
      'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;',
      'add_header Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'none\'; base-uri \'self\'" always;',
      'add_header X-Content-Type-Options "nosniff" always;',
      'add_header X-Frame-Options "DENY" always;',
      'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
      'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
      'add_header Cross-Origin-Opener-Policy "same-origin" always;',
    ].join("\n");
  }

  if (target === "nextjs") {
    return `// next.config.ts
const securityHeaders = [
  { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains; preload" },
  { key: "Content-Security-Policy", value: "default-src 'self'; object-src 'none'; frame-ancestors 'none'" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
];

export default {
  poweredByHeader: false,
  async headers() {
    return [{ source: "/(.*)", headers: securityHeaders }];
  },
};`;
  }

  return `// Express.js (with helmet)
import helmet from "helmet";

app.disable("x-powered-by");
app.use(
  helmet({
    hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
    frameguard: { action: "deny" },
    referrerPolicy: { policy: "strict-origin-when-cross-origin" },
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
      },
    },
  }),
);`;
}
