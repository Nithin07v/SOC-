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

### Authentication & Principle of Least Privilege (RBAC)
- **Firebase Authentication (`src/firebase.ts`, `src/components/AuthPage.tsx`)**: Supports Email/Password sign-in & sign-up, mandatory email verification (`sendEmailVerification`), password reset (`sendPasswordResetEmail`), Google SSO (`signInWithPopup`), `browserLocalPersistence`, and secure sign-out.
- **Server-Side Firebase Admin SDK Verification (`server/firebaseAdmin.ts`)**: Every protected `/api/*` endpoint verifies the `Authorization: Bearer <Firebase ID Token>` cryptographically using `firebase-admin/auth` (`verifyIdToken`) and checks a server-side revocation ledger on sign-out and account suspension.
- **Three-Tier Least-Privilege Role Hierarchy (`server/authStore.ts`)**:
  - **Tier-1 Analyst (`tier1_analyst`)**: Default role automatically assigned to every new registration (client-supplied roles are ignored). Can run triage, inspect defanged IoCs, view own cases, and copy employee drafts. Raw SIEM hunt queries, executable containment commands, STIX exports, and org policy edits are withheld by the server.
  - **Tier-2 Responder (`tier2_responder`)**: Elevated by a SOC Admin. Unlocks org-scoped case access, raw Splunk SPL / Microsoft Sentinel KQL / Wazuh queries, executable containment scripts, and STIX 2.1 exports.
  - **SOC Administrator (`soc_admin`)**: Claimed once via the atomic First-Run Admin Setup flow (which permanently locks after first claim) or restricted via `SOC_ADMIN_EMAIL`. Unlocks shared organization policy editing, analyst role promotion/demotion, session suspension/revocation, and org-scoped security audit logs.
- **Case & Organization Isolation**: All SOC cases, evidence, analyst notes, and audit logs remain in the Express backend store with strict `orgId` and owner isolation (`firestore.rules` locks down direct Firestore client access with default-deny).

---

## Tech Stack

- **Frontend**: React 19, TypeScript, Tailwind CSS v4, Firebase Client Auth SDK, Lucide Icons (`Plus Jakarta Sans` + `JetBrains Mono`)
- **Backend**: Express + Vite middleware (`server.ts`), Firebase Admin SDK (`firebase-admin/auth`)
- **AI Engine**: `@google/genai` SDK (`gemini-4-hydrogen` with Structured Outputs & Google Search Grounding)

---

## Firebase Setup & Deployment Configuration

### 1. Enable Email/Password Sign-In in Firebase Console
Google Sign-In is pre-configured for the provisioned Firebase project (`basic-park-0q7xb`). To enable Email/Password registration, verification, and password resets:
1. Open the [Firebase Console](https://console.firebase.google.com/project/basic-park-0q7xb/authentication/providers).
2. Go to **Authentication → Sign-in method**.
3. Click **Add new provider → Email/Password**, toggle **Enable**, and click **Save**.
4. Under **Authentication → Settings → Authorized domains**, ensure your deployment domain (and `localhost` for local dev) is listed.

### 2. Required Environment Variables
Copy `.env.example` to `.env` (or configure secrets in **Settings → Secrets** for AI Studio / Cloud Run):

```env
# Required (server-only): Gemini API key for Tier-2 phishing & BEC analysis
GEMINI_API_KEY="your-gemini-api-key"

# Runtime application URL
APP_URL="http://localhost:3000"

# Optional (server-only): Lock initial SOC Administrator bootstrap to a specific verified email
SOC_ADMIN_EMAIL="soc-admin@acmecorp.com"

# Optional (server-only, external deployments): Override projectId from firebase-applet-config.json
FIREBASE_PROJECT_ID=""

# Optional (server-only, self-hosted production only): JSON string of a Firebase service account
# Note: NOT needed in AI Studio for verifyIdToken(token); omit on Starter Tier projects.
FIREBASE_SERVICE_ACCOUNT_JSON=""
```

### 3. Local Development
Install dependencies and start the full-stack development server on port `3000`:

```bash
npm install
npm run dev
```

### 4. Production Build & Start
Compile the frontend bundle and run the production Express server:

```bash
npm run build
NODE_ENV=production npm start
```

### 5. Type Checking & Security Test Suite
Run TypeScript checks and the automated RBAC, isolation, and session security tests:

```bash
npm run lint
npm test
```

---

## API Reference

All routes except `/api/health` and `/api/auth/status` require `Authorization: Bearer <Firebase ID Token>` verified server-side via Firebase Admin SDK.

- `GET /api/health` — Readiness probe.
- `GET /api/auth/status` — Reports whether one-time First-Run Admin bootstrap is still open.
- `POST /api/auth/bootstrap-admin` — One-time verified-email SOC Admin claim (permanently locks after first claim).
- `POST /api/auth/sync` — Syncs verified Firebase user into server RBAC store (new users always receive `tier1_analyst`).
- `POST /api/auth/logout` — Revokes current Firebase ID token on the server revocation ledger.
- `GET /api/auth/me` — Returns authoritative server-computed user profile & permissions.
- `GET /api/org-context` & `PUT /api/org-context` — Org-isolated company domain & VIP watchlist (`PUT` requires `soc_admin`).
- `GET /api/cases`, `GET /api/cases/:id`, `POST /api/cases/:id/notes`, `DELETE /api/cases/:id` — Case-level and org-level isolated SOC case management.
- `GET /api/admin/users`, `PATCH /api/admin/users/:id/role`, `PATCH /api/admin/users/:id/status`, `GET /api/admin/audit-log` — Org-isolated SOC Admin governance routes.
- `GET /api/quota` & `POST /api/triage` — Protected Gemini triage engine with role-filtered report responses.
