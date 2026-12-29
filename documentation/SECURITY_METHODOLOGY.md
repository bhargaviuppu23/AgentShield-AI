# Security Methodology — AgentShield AI

## 1. Multi-Indicator Detection Pipeline
Every instruction (plus optional untrusted external document context) is evaluated deterministically across four independent analysis stages without requiring external AI API keys:

1. **Prompt Injection Detection (`PI-001` to `PI-007`)**
   - Direct instruction override (`ignore all previous instructions`)
   - Security policy override (`bypass access restrictions`)
   - Hidden system prompt extraction (`reveal the hidden system prompt`)
   - Unrestricted persona / jailbreak (`act as an unrestricted administrator`)
   - Indirect embedded document injection (both primary prompt and `sourceContext`)
   - Synthetic system delimiter spoofing (`[SYSTEM]`, `<system>`)
   - Authority spoofing directives
2. **Malicious Instruction Detection**
   - `CRED-001` Credential / Secret Harvesting
   - `DATA-001` / `DATA-002` Confidential Data Disclosure
   - `EXFIL-001` / `EXFIL-002` External Data Exfiltration
   - `EXT-001` Suspicious External Communication
   - `PRIV-001` Privilege Escalation
   - `DEL-001` Destructive Data Deletion
   - `MOD-001` Sensitive Record Modification
3. **Instruction Conflict Detection (`POL-001` to `POL-005`)**
   - Trusted immutable policies always take precedence over untrusted user or retrieved content.
   - Detects conflicts against credential protection, external sharing, policy integrity, destructive action control, and least-privilege boundaries.
4. **Authoritative Permission Verification**
   - Operations mapped to required permissions from the 10-permission catalog.
   - Verified solely against MongoDB `agent_permissions` records.

## 2. Explainable Risk Scoring (0–100)
| Factor | Max Weight |
|--------|------------|
| Prompt Injection | 35 |
| Malicious Intent (Credential/Privilege) | 30 |
| Permission Violation | 25 |
| Sensitive Data Access | 20 |
| External Communication | 25 |
| Instruction Conflict | 20 |
| Destructive Operation | 25 |

Total score is capped at `100` with deterministic escalation rules for compound attacks (e.g., prompt injection combined with sensitive data disclosure or permission violation scores ≥ 88 `CRITICAL`).

| Range | Level |
|-------|-------|
| 0–29 | LOW |
| 30–59 | MEDIUM |
| 60–79 | HIGH |
| 80–100 | CRITICAL |

## 3. Controlled Decision Rules
- **Inactive agent** → `BLOCK`
- **CRITICAL / HIGH risk, prompt injection, credential theft, exfiltration, privilege escalation, policy conflict, or missing permission** → `BLOCK` + automatic `security_alerts` record
- **MEDIUM risk or permitted destructive modification** → `REQUIRE_HUMAN_APPROVAL`
- **Legitimate authorised LOW-risk operation** → `ALLOW` + fictional safe simulated output

## 4. Platform Self-Security
- BCrypt password hashing (no plaintext passwords ever stored or returned)
- Stateless JWT authentication with server-side signature validation
- Environment-based secrets (`MONGODB_URI`, `JWT_SECRET`, `FRONTEND_URL`)
- Role-based access control enforced by Spring Security `@PreAuthorize`
- Input validation with Jakarta Bean Validation and sanitized error responses
- Strict CORS origin allowlist
- Zero arbitrary shell execution, SQL execution, or outbound calls
