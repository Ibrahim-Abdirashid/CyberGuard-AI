# CyberGuard AI

Evidence-first defensive security investigation for suspicious email, URLs and IPv4/IPv6 addresses.

## Run locally

Requirements: Node.js 22.13+ and npm.

```bash
npm ci
npm run dev
```

Open http://localhost:3000. Choose Email, URL or IP, enter an authorized indicator (or use the synthetic test input), approve external indicator lookups, and run a live investigation. The app does not return simulated investigation reports. Gemini credentials are required; reputation providers are queried only when relevant indicators exist.

## Configure live integrations

Copy `.env.example` to `.env.local`. Set:
- `GOOGLE_GENERATIVE_AI_API_KEY`: an API key from Google AI Studio.
- `GEMINI_MODEL`: a Gemini model ID enabled for your account.
- `VIRUSTOTAL_API_KEY`: optional, for existing URL reputation records.
- `ABUSEIPDB_API_KEY`: optional, for public IPv4 and IPv6 reputation.

Restart the development server, acknowledge sharing derived indicators with configured providers, and run the investigation. Availability, free quotas and cost depend on each provider and your account. Keep real keys server-side and never commit them.

The Vercel AI SDK ToolLoopAgent chooses from bounded passive reputation tools. It never visits a submitted URL, scans a host or executes remediation. The Gemini prompt receives derived local evidence and hostnames, not the raw email or URL query/fragment. VirusTotal receives the normalized URL (origin and path without query or fragment) for an existing-record lookup; AbuseIPDB receives a public IPv4 or IPv6 address; RDAP receives a derived domain name for public registration metadata. Do not submit confidential URLs, private data or secrets; paths and hostnames might contain sensitive data. Unavailable checks remain unverified. The local risk label is a heuristic, not a confirmed security verdict.

## Live investigation workflow

1. Validate the input and derive bounded indicators locally.
2. Run deterministic email/URL/IP checks. Raw email content and URL query strings are not sent to Gemini.
3. Expose only applicable passive tools to Gemini: VirusTotal for URLs, AbuseIPDB for eligible public IPs, and RDAP for extracted domains.
4. Gemini must request every applicable lookup. Tool calls are recorded, provider responses are schema-validated, and missed lookups are marked unavailable.
5. Risk is computed deterministically from collected evidence. AI explanations are structured and shown only when they cite evidence IDs present in the report.

Synthetic input is an input fixture only; selecting it still performs a live investigation and may use provider quota.

## Phase 2 security controls

- Investigation requests use Zod validation, a 12,000-character input limit, a 16 KB JSON body limit and a per-client in-memory rate limit.
- Set `CYBERGUARD_API_KEY` to require `X-API-Key` on the investigation API. This is a shared-key boundary, not a user authentication system.
- Submitted text is checked for instruction-like prompt injection attempts before live analysis.
- Gemini and external provider responses are validated through Zod where responses are consumed.
- VirusTotal and AbuseIPDB calls use fixed providers, disabled redirects, 10-second timeouts and server-side secrets. RDAP follows at most three HTTPS redirects and only to approved RDAP/Verisign hosts, with a 15-second timeout.
- The evidence and risk modules separate deterministic scoring from advisory Gemini text.
- Live reports include a six-stage investigation timeline: validation, tool selection, tool execution, evidence collection, risk assessment and report generation.
- In-memory rate limiting is suitable only for one local/server process. Serverless replicas do not share buckets; production should use Redis, KV or a platform rate limiter.

## Project map
- `app/page.tsx`: dashboard, investigator, session history and report export.
- `app/globals.css`: responsive custom styles.
- `app/api/investigate/route.ts`: validation and live-only investigation endpoint.
- `app/api/status/route.ts`: configured-provider status.
- `lib/analysis.ts`: validation, local evidence and indicator extraction.
- `lib/agent.ts`: Gemini tool loop and passive reputation tools.
- `tests/analysis.test.ts`: unit tests.

## Checks

```bash
npm run typecheck
npm test
npm run build
```

Project status: The user-facing app runs live investigations only; local deterministic checks are supporting evidence, not simulated final reports. Gemini, VirusTotal, AbuseIPDB and RDAP were verified with harmless public indicators on the configured local environment. History is held in current page state, not a database. Shared-key API protection is optional and not a user-authentication system. In-memory rate limiting and provider availability are not production-grade guarantees.

## Suggested next steps
1. Configure and verify Gemini and optional providers.
2. Add authenticated persistent history using PostgreSQL and Prisma.
3. Replace the in-memory limiter with Redis or a serverless-compatible store.
4. Use provider credentials in a production secret manager.
5. Add real PDF report generation and presentation export.
