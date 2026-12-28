import { useMemo, useState } from "react";
import {
  auditSecurityHeaders,
  generateRemediationSnippet,
  type SnippetTarget,
} from "./lib/auditor";

const SAMPLE_WEAK = `HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Server: nginx/1.18.0
X-Powered-By: Express
Cache-Control: public, max-age=3600`;

const SAMPLE_HARDENED = `HTTP/2 200
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
Cross-Origin-Opener-Policy: same-origin`;

export function App() {
  const [rawHeaders, setRawHeaders] = useState(SAMPLE_WEAK);
  const [target, setTarget] = useState<SnippetTarget>("nginx");
  const [copied, setCopied] = useState(false);

  const report = useMemo(() => auditSecurityHeaders(rawHeaders), [rawHeaders]);
  const snippet = useMemo(() => generateRemediationSnippet(target), [target]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(snippet);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="shell">
      <header className="topbar">
        <div>
          <span className="eyebrow">S4TECH · APPSEC TOOLING</span>
          <h1>SecHeader Auditor</h1>
          <p className="subtitle">
            Client-side OWASP HTTP security header analyzer &amp; hardening snippet generator.
          </p>
        </div>
        <div className={`grade-box grade-${report.grade[0].toLowerCase()}`}>
          <span className="grade-letter">{report.grade}</span>
          <span className="grade-score">{report.score} / 100</span>
        </div>
      </header>

      <main className="grid">
        <section className="panel">
          <div className="panel-head">
            <h2>HTTP Response Headers</h2>
            <div className="btn-group">
              <button type="button" onClick={() => setRawHeaders(SAMPLE_WEAK)}>
                Load Weak Sample
              </button>
              <button type="button" onClick={() => setRawHeaders(SAMPLE_HARDENED)}>
                Load Hardened Sample
              </button>
            </div>
          </div>
          <textarea
            aria-label="HTTP Response Headers"
            value={rawHeaders}
            onChange={(e) => setRawHeaders(e.target.value)}
            rows={10}
            spellCheck={false}
            placeholder="Paste output from `curl -I https://example.com` or Burp Suite..."
          />
          <div className="meta-row">
            <span>Parsed headers: {report.parsedCount}</span>
            <span>
              Pass: {report.passedCount} · Warn: {report.warningCount} · Fail: {report.failedCount}
            </span>
          </div>
        </section>

        <section className="panel">
          <div className="panel-head">
            <h2>Hardening Config</h2>
            <div className="btn-group">
              {(["nginx", "nextjs", "express"] as const).map((item) => (
                <button
                  key={item}
                  type="button"
                  className={target === item ? "active" : ""}
                  onClick={() => setTarget(item)}
                >
                  {item === "nextjs" ? "Next.js" : item.charAt(0).toUpperCase() + item.slice(1)}
                </button>
              ))}
              <button type="button" onClick={handleCopy}>
                {copied ? "Copied" : "Copy"}
              </button>
            </div>
          </div>
          <pre className="code-block">
            <code>{snippet}</code>
          </pre>
        </section>
      </main>

      <section className="panel findings-panel">
        <h2>Audit Findings</h2>
        <div className="findings-list">
          {report.findings.map((item) => (
            <article key={item.id} className={`finding finding-${item.status}`}>
              <div className="finding-top">
                <strong>{item.header}</strong>
                <span className={`pill pill-${item.status}`}>
                  {item.status.toUpperCase()}
                  {item.scoreDelta < 0 ? ` (${item.scoreDelta})` : ""}
                </span>
              </div>
              <p>{item.summary}</p>
              <p className="rec">Recommendation: {item.recommendation}</p>
            </article>
          ))}
        </div>
      </section>

      <footer className="footer">
        Built by <a href="https://github.com/0-d3y">SaMi (@0-d3y)</a> · S4Tech · Yemen
      </footer>
    </div>
  );
}

export default App;
