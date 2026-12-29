# API Documentation — AgentShield AI

Base URL (local): `http://localhost:8080/api`  
Swagger UI: `http://localhost:8080/swagger-ui.html`  
OpenAPI JSON: `http://localhost:8080/v3/api-docs`

All endpoints except `/api/health`, `/api/auth/login`, and `/api/auth/register` require:
```
Authorization: Bearer <jwt_token>
```

## Health
| Method | Path | Access | Description |
|--------|------|--------|-------------|
| GET | `/api/health` | Public | Liveness check for Render/Docker |

## Authentication
| Method | Path | Access | Description |
|--------|------|--------|-------------|
| POST | `/api/auth/register` | Public | Register user (first user gets `ADMIN`, others `SECURITY_ANALYST`) |
| POST | `/api/auth/login` | Public | Authenticate and return JWT + user profile |
| GET | `/api/auth/me` | Authenticated | Return current user profile (password excluded) |

## Users & Preferences
| Method | Path | Access | Description |
|--------|------|--------|-------------|
| GET | `/api/users` | ADMIN | List all registered users |
| PATCH | `/api/users/{id}/role` | ADMIN | Update user role |
| GET | `/api/users/preferences` | Authenticated | Read user preferences |
| PUT | `/api/users/preferences` | Authenticated | Update security/notification preferences |

## AI Agents
| Method | Path | Access | Description |
|--------|------|--------|-------------|
| GET | `/api/agents` | Authenticated | List all AI agents |
| GET | `/api/agents/{id}` | Authenticated | Get single agent details |
| POST | `/api/agents` | ADMIN | Create new agent |
| PUT | `/api/agents/{id}` | ADMIN | Update agent details/permissions |
| DELETE | `/api/agents/{id}` | ADMIN | Delete agent and permission record |
| PATCH | `/api/agents/{id}/status` | ADMIN | Activate (`ACTIVE`) or deactivate (`INACTIVE`) |
| GET | `/api/agents/{id}/permissions` | Authenticated | Get agent permissions |
| PUT | `/api/agents/{id}/permissions` | ADMIN | Replace agent permissions in MongoDB |
| GET | `/api/agents/{id}/interactions` | Authenticated | Get interaction history for agent |

## Permissions & Policies
| Method | Path | Access | Description |
|--------|------|--------|-------------|
| GET | `/api/permissions` | Authenticated | List all 10 system permissions |
| GET | `/api/permissions/policies` | Authenticated | List 5 immutable trusted policies |

## Security Analysis & Simulation
| Method | Path | Access | Description |
|--------|------|--------|-------------|
| POST | `/api/security/analyze` | Authenticated | Analyse instruction without simulated execution |
| POST | `/api/security/simulate` | Authenticated | Assess + simulate safe mock output if allowed |
| POST | `/api/security/seed-demo` | Authenticated | Load 10 clearly labelled demo scenarios through the engine |

## Interactions
| Method | Path | Access | Description |
|--------|------|--------|-------------|
| GET | `/api/interactions` | Authenticated | Search/filter (`search`, `agentId`, `threatCategory`, `riskLevel`, `decision`, `sort`) |
| GET | `/api/interactions/{id}` | Authenticated | Get full interaction breakdown |
| POST | `/api/interactions/{id}/approve` | Authenticated | Approve a `PENDING_APPROVAL` interaction |
| POST | `/api/interactions/{id}/reject` | Authenticated | Reject a `PENDING_APPROVAL` interaction |

## Dashboard
| Method | Path | Access | Description |
|--------|------|--------|-------------|
| GET | `/api/dashboard/stats` | Authenticated | 6 KPI counts + open alert count + demo flag |
| GET | `/api/dashboard/risk-distribution` | Authenticated | Counts by `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| GET | `/api/dashboard/threat-distribution` | Authenticated | Counts per threat category |
| GET | `/api/dashboard/agent-activity` | Authenticated | Per-agent safe/blocked/pending totals & avg risk |
| GET | `/api/dashboard/timeline` | Authenticated | Daily bucketed interaction counts |
| GET | `/api/dashboard/activity` | Authenticated | Latest 8 interactions and 6 alerts |

## Security Alerts
| Method | Path | Access | Description |
|--------|------|--------|-------------|
| GET | `/api/alerts` | Authenticated | Filter by `search`, `status`, `severity`, `agentId` |
| GET | `/api/alerts/{id}` | Authenticated | Get single alert |
| PUT | `/api/alerts/{id}/acknowledge` | Authenticated | Transition alert to `ACKNOWLEDGED` |
| PUT | `/api/alerts/{id}/resolve` | Authenticated | Transition alert to `RESOLVED` |

## Assessment Reports
| Method | Path | Access | Description |
|--------|------|--------|-------------|
| GET | `/api/reports` | Authenticated | List generated reports |
| POST | `/api/reports/generate` | Authenticated | Generate report from real DB records |
| GET | `/api/reports/{id}` | Authenticated | Get report details |
| GET | `/api/reports/{id}/export/csv` | Authenticated | Download CSV report |

## Testing Lab
| Method | Path | Access | Description |
|--------|------|--------|-------------|
| GET | `/api/testing/scenarios` | Authenticated | List all 22 predefined scenarios |
| POST | `/api/testing/scenarios/{id}/execute` | Authenticated | Execute single scenario via real engine |
| POST | `/api/testing/run-all` | Authenticated | Execute all 22 scenarios & return summary |
| GET | `/api/testing/results` | Authenticated | Persisted execution history |
