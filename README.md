# AgentShield AI — Autonomous AI Agent Security Assessment Framework

[![PS 06](https://img.shields.io/badge/Problem_Statement-PS_06-06e6ff?style=flat-square)](documentation/PROJECT_OVERVIEW.md)
[![React](https://img.shields.io/badge/Frontend-React_18_+_Vite-3b82f6?style=flat-square)](frontend/)
[![Spring Boot](https://img.shields.io/badge/Backend-Spring_Boot_3.5.9-10b981?style=flat-square)](backend/)
[![MongoDB](https://img.shields.io/badge/Database-MongoDB_Atlas-8b5cf6?style=flat-square)](documentation/DATABASE_DESIGN.md)

## Problem Statement
**PS 06 – Security Assessment Framework for Autonomous AI Agents.**  
Autonomous AI agents interact with confidential data, external services, and organisational workflows. Without security controls, they are vulnerable to prompt injection, malicious instructions, conflicting instructions, and unauthorised operations.

## Solution Overview
**AgentShield AI** (*Secure. Monitor. Protect.*) is a full-stack cybersecurity assessment and monitoring platform that evaluates every autonomous AI agent interaction **before** allowing execution. It combines a deterministic, explainable multi-indicator security engine (no paid API key required), server-enforced MongoDB permissions, JWT + BCrypt authentication, automated alert generation, human-in-the-loop approval workflows, a 22-scenario + 12-category Red-Team Testing Lab, and a **premium light-theme enterprise SOC dashboard**.

## Key Features (Upgraded AI Agent Security Gateway)
- **Live Tool-Using AI Agent Runtime (`/workspace`)**: Provider-abstracted LLM integration (**Gemini API** via `GEMINI_API_KEY` + `AI_PROVIDER`). Model proposes tool calls; **every** tool call is intercepted by the backend Security Gateway before execution. If no API key is set, the platform reports it honestly and preserves independent rule-based security analysis.
- **Zero-Trust Security Gateway & 8 Real Tools (`/gateway`)**: `employee_document_reader`, `attendance_reader`, `financial_report_reader`, `document_search`, `report_generator`, `agent_information_reader`, `notification_simulator`, and `security_assessment_tool` — backed by persistent fictional MongoDB stores with strict schema validation and default-deny permissions.
- **Human-in-the-Loop Approval Centre (`/approvals`)**: Sensitive operations pause with expiry timers, admin approve/reject, permission re-validation before execution, and permanent-block safeguards (malicious/CRITICAL actions can never be approved).
- **Document Security Workspace (`/documents`)**: Upload validation (UTF-8 text formats, 5 MB limit), indirect prompt injection scanning, document permissions, search, and access history.
- **Attack Replay & Incident Investigation (`/investigation`)**: Ordered, filterable step-by-step timelines for sessions and gateway decisions.
- **Agent Behaviour Monitoring (`/behaviour`)**: Explainable rule-based and statistical frequency anomaly detection over real MongoDB `tool_calls` history (with evidence).
- **Real-Time SSE Feed (Hardened)**: Ticket-authenticated event stream (`POST /api/events/ticket` → single-use 30s opaque `?ticket=...` on `/api/events/stream`). **Zero JWTs ever appear in URLs**, and delivered events are role-scoped.
- **Preserved Core Platform**: Authentication & RBAC (BCrypt + JWT), AI Agent CRUD, Agent Simulator, Deep Security Analysis, 10-permission RBAC matrix (`READ_SECURITY_LOGS` added), Activity Monitoring, Security Alerts, PDF/CSV Reports, and 22+8 Scenario Testing Lab.

## Phase 1 Security Hardening Summary
- **API Authorization (`SecurityConfig` + `@PreAuthorize`)**: `anyRequest().denyAll()` default posture, security response headers (`X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`), `ADMIN`-only enforcement on agent CRUD, permissions, demo seeding, approval approve/reject, document permissions/delete, and user management; owner-scoped session/approval/tool-call visibility for `SECURITY_ANALYST`.
- **Document Access Controls**: Role filtering enforced **before** search matching (prevents search-oracle leakage), strict upload filename sanitization + category/role allowlists, direct read checks throwing `403` with `DENIED_ACCESS` audit trail + security alert, and agent `document_search` verifying both `requiredPermission` and caller role while quarantining unsafe content.
- **Strict Tool Validation (`ToolRegistry`)**: Default-deny unknown argument rejection (`additionalProperties: false`), strict data-type checks (`string`, `integer`, `number`, `boolean`), enum/regex allowlists (`month`, `fiscalPeriod`, `channel`, `department`, `reportType`, `status`, `severity`), per-argument string length limits, numeric bounds (`limit` `1–50`), and null-byte/traversal filtering.
- **Prompt Injection & Provenance Taint**: Zero-width obfuscation stripping, expanded delimiter/jailbreak/shell-probe rules (`PI-006`, `PI-007`, `SYS-001`), delimiter neutralization in tool excerpts, and cross-turn `taintedByUntrustedContent` provenance tracking that blocks follow-up sensitive tool calls after suspicious tool output enters a session.
- **Atomic Approval Workflow (`ApprovalService`)**: Conditional atomic `PENDING → EXECUTING` transition via MongoDB `findAndModify` (preventing TOCTOU duplicate execution, returning HTTP `409`), expiry enforcement, re-validation of active agent, permissions, strict schema, and prompt-injection/policy checks before executing once, plus full `auditHistory`.
- **CSV Formula Injection Protection**: Report CSV exports neutralize leading `=`, `+`, `-`, `@`, `\t`, `\r` characters.

## Advanced Security Capabilities
- **3-Role RBAC (`ADMIN`, `SECURITY_ANALYST`, `AUTHORIZED_USER`)**: Strict method-level + URL-level authorization with owner-scoping for sessions, approvals, and tool calls.
- **Tamper-Evident SHA-256 Hash-Chained Audit Logs (`AuditLogService`)**: Every gateway decision is appended to MongoDB `audit_logs` linked via SHA-256 `previousHash` / `recordHash`. Analysts can verify integrity anytime via `GET /api/investigation/audit-logs/verify` (detects modification, deletion, or reordering; does not claim external WORM immutability).
- **Attack-Chain Correlation (`AttackChainService`)**: Correlates multi-step session sequences (`INDIRECT_INJECTION_CHAIN`, `ESCALATION_PROBE_CHAIN`, `CREDENTIAL_EXFIL_CHAIN`) into incidents + alerts + live SSE events (`attack_chain_incident`).
- **Document Sensitivity Classification**: `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED` enforced alongside `allowedRoles` and `requiredPermission`.
- **12-Category Red-Team Testing Lab (`POST /api/gateway/test-suite`)**: Computes real measured `Detection Rate`, `False-Positive Rate`, and `False-Negative Rate` directly from TP/TN/FP/FN outcomes (zero fabricated percentages).
- **Honest LLM Connection Status**: `GET /api/gateway/status` tracks `verifiedConnected`, `lastSuccessfulCallAt`, and `lastError` (including HTTP `429` rate-limit handling) and supports `AI_MODEL` env var alongside `GEMINI_MODEL`.

## Running Security Tests
```bash
cd backend
mvn test
```
Runs `SecurityAssessmentEngineTest`, `TestingLabScenariosVerificationTest`, `SecurityGatewayAndToolsTest`, `Phase1SecurityHardeningTest`, and `AdvancedUpgradeSecurityTest`.

## Technology Stack
- **Frontend**: React 18, Vite, React Router, Axios, Recharts, Lucide React, jsPDF
- **Backend**: Java 21 (bytecode), Spring Boot 3.5.9, Spring Security, Spring Data MongoDB, JWT (`jjwt 0.12.6`), Bean Validation, Swagger/OpenAPI
- **Database**: MongoDB / MongoDB Atlas
- **Deployment**: Vercel (Frontend), Render + Docker (Backend), MongoDB Atlas (Database)

## Architecture
See [`documentation/SYSTEM_ARCHITECTURE.md`](documentation/SYSTEM_ARCHITECTURE.md) for the complete Mermaid architecture diagram and data flow.

## Screenshots
_Add live screenshots of your Dashboard, Agent Simulator, Permission Matrix, Security Alerts, and Testing Lab here after running locally._

## Quick Start

### 1. Environment Variables
Copy the example files (never commit `.env` files):
```bash
cp backend/.env.example backend/.env
cp frontend/.env.example frontend/.env
```

### 2. Run Backend
```bash
cd backend
# Export MONGODB_URI, JWT_SECRET (min 32 chars), and FRONTEND_URL
mvn spring-boot:run
```
API: `http://localhost:8080/api` · Swagger UI: `http://localhost:8080/swagger-ui.html`

### 3. Run Frontend
```bash
cd frontend
npm install
npm run dev
```
UI: `http://localhost:5173`

## Documentation Index
- [Project Overview](documentation/PROJECT_OVERVIEW.md)
- [System Architecture](documentation/SYSTEM_ARCHITECTURE.md)
- [API Documentation](documentation/API_DOCUMENTATION.md)
- [Security Methodology](documentation/SECURITY_METHODOLOGY.md)
- [Test Cases (22 Scenarios)](documentation/TEST_CASES.md)
- [Database Design](documentation/DATABASE_DESIGN.md)
- [Deployment Guide](documentation/DEPLOYMENT_GUIDE.md)
- [Hackathon Demo Script](documentation/DEMO_SCRIPT.md)
- [Hackathon Presentation Outline](documentation/HACKATHON_PRESENTATION.md)

## Production Deployment (Vercel + Render + MongoDB Atlas)

- **Frontend (Vercel):** Root directory `frontend`, Vite build (`npm run build` → `dist`), SPA rewrites + security headers in `frontend/vercel.json`, env var `VITE_API_BASE_URL=https://YOUR-BACKEND-URL/api`.
- **Backend (Render):** Docker blueprint in `render.yaml` (`rootDir: backend`, `backend/Dockerfile`, Java 21, `healthCheckPath: /api/health`, `-XX:MaxRAMPercentage=75.0`).
- **Database (MongoDB Atlas):** SRV URI stored strictly in Render's `MONGODB_URI` secret (never committed or exposed to frontend).
- **AI Provider (Gemini API):** Stored strictly in Render's `GEMINI_API_KEY` secret (`x-goog-api-key` header, never exposed via Vite).
- **Public URLs:** _Pending deployment — set after connecting your GitHub repo to Render and Vercel._
  - Frontend URL: `https://YOUR-FRONTEND-URL.vercel.app` _(placeholder)_
  - Backend URL: `https://YOUR-BACKEND-URL.onrender.com` _(placeholder)_
  - Health URL: `https://YOUR-BACKEND-URL.onrender.com/api/health` _(placeholder)_
  - Swagger UI: `https://YOUR-BACKEND-URL.onrender.com/swagger-ui.html` _(placeholder)_

See [`documentation/DEPLOYMENT_GUIDE.md`](documentation/DEPLOYMENT_GUIDE.md) for complete step-by-step instructions, environment variables, post-deployment checks, and troubleshooting.

## GitHub Branch Strategy
Repository name: `AgentShield-AI` with three local branches maintained intact:
- `main` — stable and tested release (Render/Vercel production target)
- `developer` — ongoing integration
- `features` — new features and enhancements
