# Deployment Guide — AgentShield AI

## 1. MongoDB Atlas Setup
1. Create a free M0 cluster in [MongoDB Atlas](https://www.mongodb.com/atlas).
2. Under **Database Access**, create a dedicated database user with read/write access to `agentshield_ai`.
3. Under **Network Access**, allow your Render backend outbound IPs (or `0.0.0.0/0` for hackathon demos with strong credentials).
4. Copy the connection string:
   ```
   mongodb+srv://<username>:<password>@<cluster>.mongodb.net/agentshield_ai?retryWrites=true&w=majority
   ```
5. Never commit credentials or `.env` files to GitHub.

## 2. Backend Deployment (Render)
1. Push repository to GitHub.
2. In Render, click **New + → Web Service** and connect the repository.
3. Set **Root Directory** to `backend`.
4. Choose **Docker** (uses `backend/Dockerfile`, multi-stage Eclipse Temurin 21 build).
5. Configure environment variables:
   - `PORT` = `8080`
   - `MONGODB_URI` = your MongoDB Atlas URI
   - `JWT_SECRET` = strong random secret (minimum 32 characters)
   - `FRONTEND_URL` = your deployed Vercel URL (e.g. `https://agentshield-ai.vercel.app`)
   - `AI_PROVIDER` = `gemini`
   - `GEMINI_API_KEY` = your Google AI Studio Gemini API key (enables live tool-using AI runtime + optional contextual threat classifier)
   - `GEMINI_MODEL` = `gemini-2.0-flash` (optional override)
   - `ENABLE_LLM_CLASSIFIER` = `true`
   - `APPROVAL_EXPIRY_MINUTES` = `60`
   - Optional: `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_PASSWORD`, `BOOTSTRAP_ADMIN_NAME`
6. Set **Health Check Path** to `/api/health`.
7. Deploy and confirm `GET https://<render-url>/api/health` returns `{ "status": "UP" }`.

## 3. Frontend Deployment (Vercel)
1. In Vercel, import the GitHub repository.
2. Set **Root Directory** to `frontend`.
3. Framework preset: **Vite** (`npm run build`, output directory `dist`).
4. Set environment variable:
   - `VITE_API_BASE_URL` = `https://<render-url>/api`
5. `frontend/vercel.json` is preconfigured with SPA rewrite rules so direct navigation to `/dashboard`, `/simulator`, etc. works cleanly.
6. Update Render's `FRONTEND_URL` to match the final Vercel URL to enable CORS.

> Note: Neither Render nor Vercel deployment has been triggered automatically from this workspace; follow the steps above to deploy to your own accounts.
