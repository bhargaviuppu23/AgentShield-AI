# AgentShield AI Frontend

Enterprise cybersecurity Security Operations Center (SOC) UI built with React, Vite, Axios, Recharts, and Lucide React.

## Setup

```bash
cp .env.example .env
npm install
npm run dev
```

## Production Build

```bash
npm run build
```

Deploy `dist/` to Vercel with `VITE_API_BASE_URL` pointing to your deployed Spring Boot backend `/api` URL.
