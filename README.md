# Web Security Inspector

Enter a website address and get a graded security report. Each finding explains the risk, maps to OWASP and CWE references where relevant, and suggests a fix.

## What it checks

| Area | Checks |
| --- | --- |
| **Headers** | Content-Security-Policy, HSTS, clickjacking protection, MIME sniffing, server version disclosure |
| **TLS** | Certificate validity, issuer, expiry and protocol |
| **DNS** | SPF and DMARC records |
| **Exposed files** | `.git`, `.env` and `security.txt` |
| **Cookies** | Session cookie attributes |
| **Page content** | Mixed content and Subresource Integrity |
| **Network** | A small set of common ports |

It also identifies the site's technologies and hosting provider.

## Features

- Score out of 100 with a grade from A+ to F
- Live progress while a scan runs
- Side-by-side comparison of two domains
- Scan history saved in the browser
- PDF report export
- Example fixes for Nginx, Apache and Next.js on some findings

## Tech stack

Next.js 16 · React 19 · TypeScript · Tailwind CSS · jsPDF

## Getting started

```bash
git clone https://github.com/muzamilkehar/web-security-inspector.git
cd web-security-inspector
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000). No environment variables are needed.

## How it works

`app/api/scan/route.ts` runs the scan on the server and streams progress to the page. The checks live in `lib/scanner.ts`, and technology detection is in `lib/fingerprint.ts`.

The scanner blocks local hostnames and common private IPv4 ranges. Hosting details come from [ip-api.com](https://ip-api.com).

## Responsible use

Only scan websites you own or have permission to test. A scan connects to common ports and requests a few sensitive paths. Results are a starting point, not a replacement for a full security audit.
