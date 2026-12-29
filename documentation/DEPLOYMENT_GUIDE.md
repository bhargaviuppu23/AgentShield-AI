# Production Deployment Guide — AgentShield AI

**Architecture:** `Browser → Vercel Frontend → Render Spring Boot Backend → MongoDB Atlas` (+ backend-only Gemini API)

> **Status note:** Render, Vercel, and GitHub remotes are **not** connected from this workspace, so no live public URLs exist yet. Follow the steps below to deploy cleanly using your own accounts. Never commit `.env` files, API keys, or MongoDB credentials.

---

## 1. Push to GitHub (Preserve All 3 Branches)

Create an empty repository named **`AgentShield-AI`** on GitHub (do not initialize with a README), then run locally:

```bash
cd agentshield-ai
git remote add origin https://github.com/<your-username>/AgentShield-AI.git

# Verify working tree and branches before pushing
git status
git branch -a

# Push all three existing branches (no force-push)
git push -u origin main
git push -u origin developer
git push -u origin features
```

Branch roles:
- `main` — stable, tested, production-deployed branch
- `developer` — ongoing integration
- `features` — new features and enhancements

---

## 2. MongoDB Atlas Setup (Preserve Existing Records)

1. Use your existing MongoDB Atlas cluster (`agentshield_ai` database). Do **not** drop existing collections or records.
2. Under **Database Access**, confirm your database user has read/write access only to `agentshield_ai`.
3. Under **Network Access**, allow Render's outbound IPs (or `0.0.0.0/0` for hackathon demos with a strong password).
4. Copy the SRV connection string (URL-encode any special characters in the password):
   ```
   mongodb+srv://<username>:<password>@<cluster>.mongodb.net/agentshield_ai?retryWrites=true&w=majority
   ```
5. Store it **only** in Render's `MONGODB_URI` environment variable (and gitignored `backend/.env` for local runs). Never expose it to the frontend or print it in logs.

---

## 3. Backend Deployment on Render (Docker)

A production **`render.yaml`** blueprint is included at the repository root, and **`backend/Dockerfile`** performs a multi-stage Java 21 + Maven build with non-root execution and container-aware JVM memory (`-XX:MaxRAMPercentage=75.0`).

### Option A — One-Click Blueprint (`render.yaml`)
1. In Render, click **New + → Blueprint** and connect `AgentShield-AI`.
2. Render reads `render.yaml` (`rootDir: backend`, `runtime: docker`, `branch: main`, `healthCheckPath: /api/health`).
3. Fill in the prompted `sync: false` secrets:
   - `MONGODB_URI` — your MongoDB Atlas SRV string
   - `FRONTEND_URL` — your final Vercel URL (update after Step 4, no trailing slash required; comma-separated allowed)
   - `GEMINI_API_KEY` — optional Google AI Studio key (kept strictly server-side)

### Option B — Manual Web Service
| Setting | Value |
|---|---|
| Service Name | `agentshield-ai-backend` |
| Runtime | `Docker` |
| Root Directory | `backend` |
| Dockerfile Path | `./Dockerfile` |
| Branch | `main` |
| Health Check Path | `/api/health` |

### Required Backend Environment Variables (Render)
| Variable | Value / Notes |
|---|---|
| `PORT` | `8080` (or injected dynamically by Render) |
| `MONGODB_URI` | MongoDB Atlas SRV URI |
| `JWT_SECRET` | Strong random secret (min 32 characters; `generateValue: true` in `render.yaml`) |
| `JWT_EXPIRATION_MS` | `86400000` (24 hours) |
| `FRONTEND_URL` | `https://YOUR-FRONTEND-URL.vercel.app` (exact origin; wildcard `*` rejected) |
| `AI_PROVIDER` | `gemini` |
| `GEMINI_API_KEY` | Your Gemini API key (backend only, never in Vite) |
| `AI_MODEL` | `gemini-2.0-flash` |
| `ENABLE_LLM_CLASSIFIER` | `true` |
| `APPROVAL_EXPIRY_MINUTES` | `60` |
| `SWAGGER_ENABLED` | `true` (set `false` to disable public OpenAPI docs) |
| `BOOTSTRAP_ADMIN_EMAIL` | Optional initial admin email |
| `BOOTSTRAP_ADMIN_PASSWORD` | Optional initial admin password |
| `BOOTSTRAP_ADMIN_NAME` | Optional initial admin display name |

### Verify Backend After Deploy
- Health endpoint: `GET https://YOUR-BACKEND-URL/api/health` → expects `{"status":"UP",...}`
- Swagger UI: `https://YOUR-BACKEND-URL/swagger-ui.html`
- OpenAPI JSON: `https://YOUR-BACKEND-URL/v3/api-docs`

---

## 4. Frontend Deployment on Vercel

`frontend/vercel.json` is preconfigured with SPA route rewrites (so refreshing nested routes like `/dashboard`, `/workspace`, `/approvals` works) and production security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`).

| Setting | Value |
|---|---|
| Framework Preset | `Vite` |
| Root Directory | `frontend` |
| Install Command | `npm install` |
| Build Command | `npm run build` |
| Output Directory | `dist` |
| Branch | `main` |

### Required Frontend Environment Variable (Vercel)
| Variable | Value |
|---|---|
| `VITE_API_BASE_URL` | `https://YOUR-BACKEND-URL/api` (note: `api.js` normalizes trailing slashes and appends `/api` automatically if omitted) |

After Vercel assigns your public URL:
1. Copy the exact Vercel origin (e.g., `https://YOUR-FRONTEND-URL.vercel.app`).
2. Set `FRONTEND_URL` on Render to that exact origin (redeploying Render applies CORS immediately).
3. Do **not** add `GEMINI_API_KEY`, `JWT_SECRET`, or `MONGODB_URI` to Vercel.

---

## 5. Post-Deployment Verification Checklist

Run these checks against the live public URLs once deployed:
1. `GET https://YOUR-BACKEND-URL/api/health` returns `200` with `{"status":"UP"}`.
2. `GET https://YOUR-BACKEND-URL/swagger-ui.html` loads Swagger UI.
3. `GET https://YOUR-BACKEND-URL/api/agents` without a JWT returns `401 Unauthorized`.
4. Open Vercel URL → light-theme Login & Registration pages load cleanly with no console errors.
5. Register/Sign in → Dashboard loads live MongoDB KPIs & charts; refreshing `/dashboard` works (SPA rewrite).
6. Test role restrictions (`AUTHORIZED_USER` calling admin endpoints returns `403 Forbidden`).
7. Test Security Gateway & Agent Simulator: legitimate request `ALLOW`, prompt injection `BLOCK`, cross-domain finance request from HR Assistant `BLOCK`.
8. Test Gemini in `/workspace`: verify `GET /api/gateway/status` shows `verifiedConnected: true` after the first live request (requires `GEMINI_API_KEY` set on Render).
9. Test Document Security upload & indirect prompt injection flagging.
10. Test Human Approval Centre pause/approve/reject + SHA-256 audit chain verification in `/investigation`.

---

## 6. Troubleshooting

- **CORS error in browser:** Confirm Render's `FRONTEND_URL` matches the exact browser origin (including `https://`, no path). Trailing slashes are automatically stripped; wildcard `*` is intentionally rejected because credentials are enabled.
- **Render health check fails on startup:** Verify `MONGODB_URI` and `JWT_SECRET` (≥ 32 chars) are set, and MongoDB Atlas Network Access allows Render outbound traffic. First boot on free-tier containers can take 45–90 seconds.
- **Frontend calls `localhost:8080`:** `VITE_API_BASE_URL` is embedded at **build time** by Vite. After setting it in Vercel, trigger a **Redeploy**.
- **Gemini returns `HTTP 429` or unavailable:** Check quota/key validity in Google AI Studio. The deterministic Security Analysis engine and Direct Tool Gateway remain fully functional independently.
- **Cold start latency:** Render free tier sleeps after inactivity; visit `/api/health` before starting a live demo.
