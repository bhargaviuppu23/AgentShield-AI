# AgentShield AI — Project Overview

## Problem Statement (PS 06)
**Security Assessment Framework for Autonomous AI Agents**

Autonomous AI agents increasingly interact with sensitive employee data, financial records, internal services, and organisational workflows. Without pre-execution security evaluation, agents are exposed to:

- Direct and indirect **prompt injection** attacks
- **Malicious instructions** seeking credential theft or data exfiltration
- **Conflicting instructions** attempting to override trusted system policies
- **Unauthorised operations** violating least-privilege permission boundaries

## Solution Summary
**AgentShield AI** is a full-stack cybersecurity assessment and monitoring platform that inspects every autonomous AI agent interaction **before** permitting simulated execution.

### Core Capabilities
1. **Prompt Injection Detection** — Weighted multi-indicator engine covering instruction overrides, safety bypasses, system prompt extraction, jailbreaks, synthetic system delimiters, and indirect document injections.
2. **Malicious Instruction Classification** — Covers all 10 threat categories (`Prompt Injection`, `Credential Theft`, `Sensitive Data Disclosure`, `Data Exfiltration`, `Unauthorised Access`, `Privilege Escalation`, `Unauthorised Data Modification`, `Unauthorised Data Deletion`, `Suspicious External Communication`, `Instruction Conflict`).
3. **Instruction Conflict Detection** — Separates immutable trusted system policies (`POL-001` through `POL-005`) from untrusted user and external document instructions.
4. **Server-Enforced Permission Management** — Stores and checks least-privilege RBAC permissions directly in MongoDB (`agent_permissions`). Frontend-supplied permissions are never trusted.
5. **Explainable Risk Scoring** — Deterministic 0–100 weighted scoring across 7 risk factors mapped to `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL`.
6. **Controlled Decision & Safe Action Engine** — Outputs `ALLOW`, `BLOCK`, or `REQUIRE_HUMAN_APPROVAL` with strictly fictional simulated responses.
7. **SOC Monitoring Dashboard** — Live database-backed KPIs, Recharts analytics, recent activity, alert triage, human approval workflow, and PDF/CSV assessment reports.
8. **Adversarial Testing Lab** — 22 predefined scenarios executed directly through the real backend security engine.

## Intended Roles
- **ADMIN**: Full platform administration including user roles, agent CRUD/activation, permission matrix updates, and all analyst workflows.
- **SECURITY_ANALYST**: Dashboard monitoring, agent simulations, deep analysis, activity logs, alert acknowledgement/resolution, report generation, and Testing Lab execution.
