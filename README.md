# SecHeader Auditor

Interactive **HTTP Security Headers & CSP Auditor** built with **React**, **TypeScript**, and **Vite** by **S4Tech (`@0-d3y`)**.

Paste raw HTTP response headers (from `curl -I`, browser DevTools, or Burp Suite) to get an instant OWASP-aligned security grade (`A+` to `F`), per-header remediation guidance, and copy-ready hardening configs for **Nginx**, **Next.js**, and **Express.js**.

## Features

- **8 OWASP Security Checks** — Audits `Strict-Transport-Security`, `Content-Security-Policy` (including `'unsafe-inline'`/`'unsafe-eval'` detection), `X-Content-Type-Options`, Clickjacking (`X-Frame-Options` & `frame-ancestors`), `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, and version disclosure (`Server` / `X-Powered-By`).
- **100% Client-Side & Privacy-First** — Zero external API calls; inspect staging or internal response headers safely in your browser.
- **Hardening Config Generator** — Instant copy-ready production templates for Nginx, Next.js (`next.config.ts`), and Express (`helmet`).
- **Strictly Typed & Tested** — TypeScript `strict: true` + Vitest unit tests + GitHub Actions CI.

## Quick Start

```bash
git clone https://github.com/0-d3y/sec-header-auditor.git
cd sec-header-auditor
npm install
npm run dev
```

## Scripts

```bash
npm run typecheck   # Strict TypeScript verification
npm test            # Run Vitest unit test suite
npm run build       # Production Vite bundle
```

## Author

- **SaMi (`@0-d3y`)** — S4Tech · Yemen
- Telegram: [@ye_7q](https://t.me/ye_7q) · Instagram: [@ye.rip](https://www.instagram.com/ye.rip)

## License

MIT License — see [LICENSE](LICENSE).
