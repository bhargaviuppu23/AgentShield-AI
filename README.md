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

## Key Features
- **Authentication & RBAC**: Register/login/logout, BCrypt hashing, JWT tokens, `ADMIN` and `SECURITY_ANALYST` roles (first registered user becomes `ADMIN`).
- **AI Agent Management**: 3 pre-seeded agents (`HR Assistant`, `Finance Assistant`, `Admin Assistant`) with full CRUD, status toggle, details modal, and interaction history.
- **Agent Simulator**: Safe sandbox simulation with real-time threat detection, permission checks, risk breakdown, policy conflict resolution, and fictional mock outputs.
- **Security Analysis Page**: Deep non-executing prompt analysis with inspection of previous evaluations.
- **Prompt Injection & Malicious Detection**: Detects 10 threat categories plus indirect injection inside untrusted external document context.
- **Instruction Conflict Detection**: 5 immutable trusted system policies (`POL-001`–`POL-005`) always override untrusted inputs.
- **Permission Management Matrix**: 10 permissions persisted in MongoDB and strictly enforced server-side.
- **Activity Monitoring & Alerts**: Searchable, filterable logs, human approval queue (`REQUIRE_HUMAN_APPROVAL`), and alert triage (`NEW` → `ACKNOWLEDGED` → `RESOLVED`).
- **Assessment Reports**: Generated from actual MongoDB records with one-click **PDF** and **CSV** exports.
- **Testing Lab**: 22 predefined scenarios executed directly through the backend security engine.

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
