# Hackathon Presentation Outline — AgentShield AI (13 Slides)

## Slide 1: Project Title — AgentShield AI
- Autonomous AI Agent Security Assessment Framework
- Problem Statement: PS 06
- Enterprise Security Operations Center (SOC) for AI Agents

## Slide 2: Problem Statement — PS 06
- Autonomous agents access internal APIs, HR data, finance systems, and workflows.
- Attackers exploit prompt injection, instruction conflicts, and missing permission boundaries.

## Slide 3: Why Autonomous AI Agents Need Security
- Unlike static apps, LLM agents interpret natural language instructions mixed with untrusted documents.
- Without pre-execution controls: sensitive data leakage, credential theft, privilege escalation, unintended destructive actions.

## Slide 4: Proposed Solution
- A zero-trust security gateway & monitoring platform sitting **before** agent execution.
- Detects threats → checks authoritative MongoDB permissions → calculates explainable risk → enforces `ALLOW` / `BLOCK` / `REQUIRE_HUMAN_APPROVAL`.

## Slide 5: System Architecture
- React + Vite SOC Frontend → Spring Boot 3 REST API → JWT & RBAC → Assessment Orchestrator → Decision Engine → MongoDB Atlas → Dashboard & Alerts.
- (Include Mermaid diagram from `SYSTEM_ARCHITECTURE.md`.)

## Slide 6: Key Features
- 3 pre-configured domain agents (HR, Finance, Admin) + full CRUD
- Interactive Agent Simulator + non-executing Security Analysis
- Server-enforced 10-permission RBAC matrix
- Real-time Alerts, Human-in-the-Loop approval queue, PDF/CSV Reports, 22-scenario Testing Lab

## Slide 7: Prompt Injection Detection
- Multi-indicator engine (`PI-001`–`PI-007`): overrides, safety bypasses, system prompt extraction, jailbreaks, delimiter spoofing, indirect document injection.
- Works 100% locally — zero dependence on paid external AI APIs.

## Slide 8: Permission Validation & Explainable Risk Assessment
- Authoritative MongoDB permission checks (`agent_permissions`).
- Deterministic weighted 0–100 score across 7 risk factors with per-factor explanation bars.

## Slide 9: Live Demonstration
- Legitimate request (`ALLOW`) → Prompt injection (`BLOCK` + `CRITICAL`) → Permission violation (`BLOCK`) → Dashboard & Alert triage.

## Slide 10: Testing and Results
- 22 predefined scenarios across 4 groups executed live through the real backend engine.
- Report exact measured pass/fail counts from your latest **Testing Lab → Run All Tests** execution (do not quote unmeasured metrics).

## Slide 11: Innovation and Advantages
- Explainable factor-by-factor risk scores (not a black box)
- Immutable trusted policy layer separating system rules from untrusted context
- Backend-enforced permissions + human-in-the-loop safety valve
- Offline-capable security engine + enterprise SOC UX

## Slide 12: Future Scope
- Optional hybrid LLM semantic classifier layered on top of deterministic rules
- Live webhook / SIEM integrations (Slack, Microsoft Teams, Splunk)
- Automated red-teaming fuzz generator for continuous agent hardening
- Multi-tenant enterprise SSO (OIDC / SAML)

## Slide 13: Conclusion
- AgentShield AI transforms autonomous agent security from reactive cleanup into proactive, explainable, pre-execution governance.
- Ready for controlled enterprise demonstrations.
