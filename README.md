# SOC Phishing & BEC Triage Copilot

A dark-mode Tier-2 Security Operations Center (SOC) web application for triaging phishing, quishing (QR-code phishing), and Business Email Compromise (BEC) incidents. Powered by Gemini 4 Hydrogen with Structured JSON Outputs and Google Search Grounding, it transforms raw `.eml` files, SMTP headers, HTML bodies, and suspicious login screenshots into actionable investigation reports, defanged Indicators of Compromise (IoCs), live-ready SIEM hunt queries, and employee ticket response drafts.

---

## Key Features

### Evidence Ingestion & Organization Context
- **Client-Side `.eml` Parser**: Drag and drop raw `.eml` files to automatically separate RFC 5322 SMTP headers from decoded plain-text and HTML body parts locally in the browser.
- **Raw Input & Safe Source Preview**: Paste SMTP headers or raw email bodies directly, and inspect untrusted HTML safely in a sandboxed, escaped `<pre>` block that never executes scripts or loads external assets.
- **Multimodal Screenshot Inspection**: Upload or clipboard-paste (`Ctrl+V` / `Cmd+V`) PNG, JPG, or WebP screenshots of rendered emails, fake SSO portals, or embedded QR codes (quishing).
- **Organization Context Drawer**: Configure your company domain, target department (`Finance`, `HR`, `IT`, `Executive`, `Legal`, `Sales`, `General`), and protected VIP executives/titles (pre-populated with AcmeCorp sample defaults) to detect lookalike domains and executive impersonation.
- **Built-In Demo Samples**: One-click sample presets for **Credential Harvesting**, **CEO Gift-Card BEC**, and **Legitimate Vendor Email** (routed through SendGrid to demonstrate third-party mailer false-positive calibration).
- **Local Triage Case History**: Automatically saves up to 20 recent triage dossiers in browser `localStorage` for quick switching and comparison.

### Triage Investigation Report
- **Top Verdict Banner**: Semantic verdict badges (`MALICIOUS`, `SUSPICIOUS_BEC`, `SPAM`, `BENIGN`), tabular confidence score gauge (`0–100%`), MITRE ATT&CK technique reference, and recommended containment action.
- **Executive Rationale & Domain Grounding**: 2–3 concise forensic bullets paired with Google Search Grounding verification comparing claimed sender domains against official corporate domains.
- **Authentication & Header Forensics**: Pass/fail status indicators for `SPF`, `DKIM`, and `DMARC`, alignment evaluation (`From` vs. `Reply-To` vs. `Return-Path`), originating relay IP, third-party ESP routing calibration notes, and flagged anomalies.
- **Extracted & Defanged IoCs Table**: Categorized indicators (`URL`, `DOMAIN`, `IP`, `FILE_HASH`) with per-row copy, **Copy All IoCs**, and **Export STIX / JSON** (valid STIX 2.1 indicator bundle download).
- **Cross-Platform SIEM Threat Hunt Queries**: Tabbed, one-click copyable queries targeting:
  - **Splunk SPL** (CIM `Email` / `Web` datamodels)
  - **Microsoft Sentinel KQL** (`EmailEvents`, `EmailUrlInfo`)
  - **Wazuh / OpenSearch** (`data.*` schema)
- **One-Click Employee Response Draft**: Verdict-tailored, polite response template ready to paste into ServiceNow, Jira, or Zendesk.

---

## Security Guardrails

- **Prompt-Injection Containment & Evasion Flagging**: Untrusted email headers and body content are pre-scanned for closing-tag breakouts (`</untrusted_email_data>`) and verdict-override directives, neutralized, and wrapped inside `<untrusted_email_data>` XML delimiters. Detected override attempts in text or screenshots are flagged as active prompt-injection evasion indicators.
- **Selective Zero-Click Defanging**: Every URL, domain, email address, and IP across narrative prose, header forensics, grounding references, employee drafts, and IoC tables is deterministically defanged (`http://` → `hxxp://`, `https://` → `hxxps://`, `.` → `[.]`, `@` → `[@]`) and rendered strictly as non-clickable text—never as `<a>` hyperlinks. Generated SIEM hunt queries intentionally retain raw (non-defanged) values inside non-clickable `<pre><code>` blocks so analysts can execute them directly against live logs.
- **Safe HTML Handling**: Untrusted email HTML is never injected into the DOM; raw source is displayed strictly as escaped text.
- **Server-Side API Key Isolation**: All Gemini API calls run exclusively through the Express backend (`POST /api/triage`) with payload size limits and strict image MIME validation (`image/png`, `image/jpeg`, `image/webp`).

---

## Tech Stack

- **Frontend**: React 19, TypeScript, Tailwind CSS v4, Lucide Icons (`Plus Jakarta Sans` + `JetBrains Mono`)
- **Backend**: Express + Vite middleware (`server.ts`)
- **AI Engine**: `@google/genai` SDK (`gemini-4-hydrogen` with Structured Outputs & Google Search Grounding)

---

## Getting Started

### Prerequisites
- Node.js 22+
- A Gemini API key configured as `GEMINI_API_KEY`

### Environment Configuration
Copy `.env.example` to `.env` and set your environment variables:

```bash
cp .env.example .env
```

```env
GEMINI_API_KEY="your-gemini-api-key"
APP_URL="http://localhost:3000"
```

### Local Development
Install dependencies and start the full-stack development server on port `3000`:

```bash
npm install
npm run dev
```

### Production Build & Start
Compile the frontend bundle and run the production Express server:

```bash
npm run build
NODE_ENV=production npm start
```

### Type Checking
```bash
npm run lint
```

---

## API Reference

### `GET /api/health`
Returns `{ "status": "ok" }` for readiness checks.

### `POST /api/triage`
Accepts email headers, email body/HTML, optional base64 screenshot (`image/png`, `image/jpeg`, or `image/webp`), and `organizationContext`, returning a validated, selectively defanged `TriageReport` JSON payload.
