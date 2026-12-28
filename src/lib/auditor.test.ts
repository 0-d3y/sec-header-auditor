import { describe, expect, it } from "vitest";
import {
  auditSecurityHeaders,
  generateRemediationSnippet,
  parseRawHeaders,
} from "./auditor";

describe("sec-header-auditor engine", () => {
  it("parses raw HTTP headers and ignores status lines", () => {
    const parsed = parseRawHeaders(
      "HTTP/2 200\nContent-Type: text/html\nX-Frame-Options: DENY\n",
    );
    expect(parsed["content-type"]).toBe("text/html");
    expect(parsed["x-frame-options"]).toBe("DENY");
  });

  it("awards A+ (100) for a fully hardened response", () => {
    const hardened = [
      "HTTP/2 200",
      "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
      "Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'",
      "X-Content-Type-Options: nosniff",
      "X-Frame-Options: DENY",
      "Referrer-Policy: strict-origin-when-cross-origin",
      "Permissions-Policy: camera=(), microphone=(), geolocation=()",
      "Cross-Origin-Opener-Policy: same-origin",
    ].join("\n");

    const report = auditSecurityHeaders(hardened);
    expect(report.score).toBe(100);
    expect(report.grade).toBe("A+");
    expect(report.failedCount).toBe(0);
    expect(report.warningCount).toBe(0);
  });

  it("flags missing critical headers and server version leaks", () => {
    const weak = "HTTP/1.1 200 OK\nServer: nginx/1.18.0\nX-Powered-By: Express";
    const report = auditSecurityHeaders(weak);
    expect(report.score).toBeLessThan(40);
    expect(report.grade).toBe("F");
    expect(report.findings.some((f) => f.id === "disclosure" && f.status === "warn")).toBe(true);
    expect(report.findings.some((f) => f.id === "csp" && f.status === "fail")).toBe(true);
  });

  it("generates remediation snippets for nginx, nextjs, and express", () => {
    expect(generateRemediationSnippet("nginx")).toContain("Strict-Transport-Security");
    expect(generateRemediationSnippet("nextjs")).toContain("poweredByHeader: false");
    expect(generateRemediationSnippet("express")).toContain("helmet");
  });
});
