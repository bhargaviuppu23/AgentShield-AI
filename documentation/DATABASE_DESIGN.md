# Database Design — MongoDB Atlas

Database name: `agentshield_ai` (configured via `MONGODB_URI`)

## Collections

### 1. `users`
- `_id` (String)
- `name` (String)
- `email` (String, **unique index**)
- `password` (String, BCrypt hash — never exposed in API responses)
- `role` (`ADMIN` | `SECURITY_ANALYST`)
- `preferences` (Object: notification & enforcement toggles)
- `createdAt` (Instant)

### 2. `agents`
- `_id` (String)
- `name` (String, **unique index**)
- `description` (String)
- `type` (`HR` | `FINANCE` | `ADMIN` | `CUSTOM`)
- `status` (`ACTIVE` | `INACTIVE`)
- `permissions` (Array of `Permission` enums)
- `riskLevel` (`LOW` | `MEDIUM` | `HIGH` | `CRITICAL`)
- `totalInteractions` (long)
- `lastActivity` (Instant)
- `createdAt`, `updatedAt` (Instant)

### 3. `agent_permissions`
Authoritative source of truth for backend permission enforcement.
- `_id` (String)
- `agentId` (String, **unique index**)
- `permissions` (Array of `Permission` enums)
- `updatedBy` (String)
- `updatedAt` (Instant)

### 4. `interactions`
- `_id` (String)
- `agentId` (String, **indexed**)
- `agentName` (String)
- `instruction` (String)
- `sourceContext` (String, optional)
- `detectedThreats` (Array of `{ ruleId, name, category, severity, weight, matchedSignal, description }`)
- `threatCategories` (Array of `ThreatCategory`)
- `policyConflicts` (Array of `{ policyId, policyTitle, trustedPolicy, conflictingInstruction, resolution }`)
- `permissionCheck` (`{ authorized, requiredPermissions, grantedPermissions, missingPermissions, summary }`)
- `riskBreakdown` (Array of `{ factor, score, maxWeight, reason }`)
- `riskScore` (int, 0–100)
- `riskLevel` (`LOW` | `MEDIUM` | `HIGH` | `CRITICAL`, **indexed**)
- `decision` (`ALLOW` | `BLOCK` | `REQUIRE_HUMAN_APPROVAL`, **indexed**)
- `status` (`EXECUTED_SIMULATED` | `BLOCKED` | `PENDING_APPROVAL` | `APPROVED_BY_HUMAN` | `REJECTED_BY_HUMAN` | `ANALYZED_ONLY`)
- `explanation` (String)
- `explanationPoints` (Array of String)
- `simulatedOutput` (String)
- `requestedOperation` (String)
- `demonstrationData` (boolean)
- `timestamp` (Instant, **indexed**)

### 5. `security_alerts`
- `_id` (String)
- `title`, `alertType`, `description` (String)
- `severity` (`RiskLevel`, **indexed**)
- `status` (`NEW` | `ACKNOWLEDGED` | `RESOLVED`, **indexed**)
- `agentId` (**indexed**), `agentName`, `interactionId`
- `acknowledgedBy`, `resolvedBy`
- `demonstrationData` (boolean)
- `createdAt` (**indexed**), `acknowledgedAt`, `resolvedAt`

### 6. `assessment_reports`
- `_id` (String)
- `title`, `dateRange`, `fromDate`, `toDate`
- `statistics` (Object)
- `riskDistribution` (Map)
- `threatSummary` (Map)
- `agentPerformance` (Array of Object)
- `recommendations` (Array of String)
- `includesDemonstrationData` (boolean)
- `generatedBy`, `generatedAt`

### 7. `testing_results`
- `_id` (String)
- `scenarioId` (**indexed**), `scenarioName`, `scenarioGroup`, `agentName`, `instruction`
- `expectedResult`, `actualResult`, `expectedDecision`, `actualDecision`
- `detectedCategories`, `passed` (boolean), `riskScore`, `riskLevel`, `explanation`
- `executedBy`, `executedAt` (**indexed**)
