# System Architecture — AgentShield AI

## End-to-End Request & Security Flow

```mermaid
flowchart TD
    User["User (Admin / Security Analyst)"]
    FE["React + Vite SOC Frontend"]
    API["Spring Boot 3 REST API"]
    Auth["JWT Authentication & RBAC Filter"]
    Orch["SecurityAssessmentOrchestrator"]

    PI["Prompt Injection Detector"]
    Mal["Malicious Instruction Detector"]
    Conf["Instruction Conflict Detector"]
    Perm["Permission Resolver (MongoDB)"]
    Risk["Weighted Risk Scoring Engine (0-100)"]

    Dec["Decision Engine"]
    Allow["ALLOW (Safe Mock Output)"]
    Block["BLOCK (Denied + Alert)"]
    Approve["REQUIRE_HUMAN_APPROVAL (Queue)"]

    DB[("MongoDB Atlas")]
    Logs["Interaction Logs"]
    Alerts["Security Alerts"]
    Reports["Assessment Reports"]
    Dash["SOC Monitoring Dashboard"]

    User --> FE --> API --> Auth --> Orch
    Orch --> PI
    Orch --> Mal
    Orch --> Conf
    Orch --> Perm
    PI --> Risk
    Mal --> Risk
    Conf --> Risk
    Perm --> Risk
    Risk --> Dec
    Dec --> Allow
    Dec --> Block
    Dec --> Approve
    Allow --> DB
    Block --> DB
    Approve --> DB
    DB --> Logs
    DB --> Alerts
    DB --> Reports
    Logs --> Dash
    Alerts --> Dash
    Reports --> Dash
```

## Module Breakdown

### 1. Frontend (`frontend/`)
- **React 18 + Vite** single-page application deployed on Vercel.
- Central **Axios client** attaches JWT Bearer tokens, maps backend errors cleanly, and handles `401` session expiration.
- **Recharts** renders live dashboard visualizations strictly from backend APIs.
- **jsPDF + jspdf-autotable** produces downloadable client-side PDF assessment reports alongside backend CSV export.

### 2. Backend (`backend/`)
- **Spring Boot 3.5.9** (Java 21 compatible bytecode) with stateless **JWT authentication**, **BCrypt** password hashing, and **Spring Security `@PreAuthorize`** RBAC.
- Clean layered architecture: `controller` → `service` → `engine` / `repository` → `model`.
- **OpenAPI / Swagger UI** exposed at `/swagger-ui.html`.

### 3. Security Assessment Engine (`com.agentshield.engine`)
Operates **100% locally with zero paid external AI API dependencies**:
- `PromptInjectionDetector` — inspects both user instructions and optional untrusted `sourceContext`.
- `MaliciousInstructionDetector` — detects 9 threat categories with regex + contextual phrases.
- `InstructionConflictDetector` — evaluates untrusted inputs against 5 immutable trusted policies.
- `PermissionResolver` — infers requested operations and verifies authoritative permissions fetched from MongoDB.
- `RiskScoringEngine` — computes deterministic weighted scores with per-factor breakdowns.
- `SecurityAssessmentOrchestrator` — combines outputs into `ALLOW`, `BLOCK`, or `REQUIRE_HUMAN_APPROVAL` and creates safe fictional mock outputs when permitted.

### 4. Persistence (`MongoDB Atlas`)
Seven indexed collections: `users`, `agents`, `agent_permissions`, `interactions`, `security_alerts`, `assessment_reports`, and `testing_results`.
