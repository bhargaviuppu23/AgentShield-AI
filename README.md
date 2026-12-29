# AgentShield AI — Autonomous AI Agent Security Assessment Framework

[![PS 06](https://img.shields.io/badge/Problem_Statement-PS_06-06e6ff?style=flat-square)](documentation/PROJECT_OVERVIEW.md)
[![React](https://img.shields.io/badge/Frontend-React_18_+_Vite-3b82f6?style=flat-square)](frontend/)
[![Spring Boot](https://img.shields.io/badge/Backend-Spring_Boot_3.5.9-10b981?style=flat-square)](backend/)
[![MongoDB](https://img.shields.io/badge/Database-MongoDB_Atlas-8b5cf6?style=flat-square)](documentation/DATABASE_DESIGN.md)

## Problem Statement
**PS 06 – Security Assessment Framework for Autonomous AI Agents.**  
Autonomous AI agents interact with confidential data, external services, and organisational workflows. Without security controls, they are vulnerable to prompt injection, malicious instructions, conflicting instructions, and unauthorised operations.

## Solution Overview
**AgentShield AI** is a full-stack cybersecurity assessment and monitoring platform that evaluates every autonomous AI agent interaction **before** allowing simulated execution. It combines a deterministic, explainable multi-indicator security engine (no paid API key required), server-enforced MongoDB permissions, JWT + BCrypt authentication, automated alert generation, human-in-the-loop approval workflows, a 22-scenario Testing Lab, and a dark-navy enterprise SOC dashboard.

## Key Features (Upgraded AI Agent Security Gateway)
- **Live Tool-Using AI Agent Runtime (`/workspace`)**: Provider-abstracted LLM integration (**Gemini API** via `GEMINI_API_KEY` + `AI_PROVIDER`). Model proposes tool calls; **every** tool call is intercepted by the backend Security Gateway before execution. If no API key is set, the platform reports it honestly and preserves independent rule-based security analysis.
- **Zero-Trust Security Gateway & 8 Real Tools (`/gateway`)**: `employee_document_reader`, `attendance_reader`, `financial_report_reader`, `document_search`, `report_generator`, `agent_information_reader`, `notification_simulator`, and `security_assessment_tool` — backed by persistent fictional MongoDB stores with strict schema validation and default-deny permissions.
- **Human-in-the-Loop Approval Centre (`/approvals`)**: Sensitive operations pause with expiry timers, admin approve/reject, permission re-validation before execution, and permanent-block safeguards (malicious/CRITICAL actions can never be approved).
- **Document Security Workspace (`/documents`)**: Upload validation (UTF-8 text formats, 5 MB limit), indirect prompt injection scanning, document permissions, search, and access history.
- **Attack Replay & Incident Investigation (`/investigation`)**: Ordered, filterable step-by-step timelines for sessions and gateway decisions.
- **Agent Behaviour Monitoring (`/behaviour`)**: Explainable rule-based and statistical frequency anomaly detection over real MongoDB `tool_calls` history (with evidence).
- **Real-Time SSE Feed**: Live event stream on `/api/events/stream`.
- **Preserved Core Platform**: Authentication & RBAC (BCrypt + JWT), AI Agent CRUD, Agent Simulator, Deep Security Analysis, 10-permission RBAC matrix (`READ_SECURITY_LOGS` added), Activity Monitoring, Security Alerts, PDF/CSV Reports, and 22+8 Scenario Testing Lab.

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

## GitHub Branch Strategy
Recommended repository name: `AgentShield-AI` with three branches:
- `main` — stable and tested release
- `developer` — ongoing integration
- `features` — new features and enhancements
