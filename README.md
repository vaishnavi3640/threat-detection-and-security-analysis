# ThreatGuard - Threat Detection & Security Analysis System

A web application that scans public websites for security vulnerabilities and privacy issues. Users sign in to run scans, download PDF reports, keep private per-website scan history, and compare Before vs After quality whenever a site is rescanned.

## Live Website

- **Frontend (Netlify)**: https://threatguard-security-analysis.netlify.app
- **Backend API (Railway)**: https://threatguard-api-production.up.railway.app

## Project Structure

```text
threat-detection-and-security-analysis/
  backend/              Flask REST API server (auth, scanning, PDFs, history)
    app.py              API routes and auth middleware
    run.py              Server entrypoint
    Dockerfile          Python 3.11 image for the backend service
    requirements.txt    Python dependencies
  frontend-react/       React + Vite dashboard
    src/pages/          Dashboard, Login, Scan, ScanResult, Reports, Reassessment, History
    src/context/        Authentication context
    src/utils/          PDF download helper
    public/_redirects   SPA fallback for Netlify
    Dockerfile          Multi-stage Node build + Nginx runtime
    nginx.conf          Serves React build and proxies /api to backend
  threatguard/          Core Python scanning and analysis package
    database/           SQLAlchemy ORM models and SQLite setup
    modules/            Security scanner, privacy analyzer, scoring, PDF report, reassessment
    tests/              Unit tests
    utils/              URL validators and helpers
  database/             MySQL reference schema, views, queries, and ER diagram
  docs/                 Architecture and workflow diagrams
  docker-compose.yml    Runs backend and frontend containers together
  netlify.toml          Netlify build and redirect config
```

## Architecture & Workflow

![ThreatGuard system architecture](docs/threatguard-architecture.png)

![ThreatGuard methodology and workflow](docs/threatguard-methodology.png)

## How Docker Works in This Project

ThreatGuard uses `docker-compose.yml` to run two connected containers on a shared Docker network:

1. **`backend` container (`backend/Dockerfile`)**
   - Starts from `python:3.11-slim`, installs `backend/requirements.txt`, and copies `backend/` and `threatguard/`.
   - Runs Flask on `0.0.0.0:5000` (`HOST=0.0.0.0`, `FLASK_DEBUG=0`) and maps port `5000:5000`.
   - Mounts `./threatguard:/app/threatguard` as a volume so your SQLite database (`threatguard/threatguard.db`) and generated PDF reports (`threatguard/outputs/`) stay saved on your machine even if containers stop or rebuild.
   - Runs a built-in `/api/health` healthcheck every 10 seconds so Docker knows when the API is ready.

2. **`frontend` container (`frontend-react/Dockerfile` + `frontend-react/nginx.conf`)**
   - Uses a **multi-stage build**:
     - **Stage 1 (`node:20-alpine`)**: Installs npm packages (`npm ci`) and builds the production React bundle (`npm run build` -> `dist/`).
     - **Stage 2 (`nginx:alpine`)**: Copies only the compiled `dist/` files into Nginx and serves them on port `80` (mapped to `3000:80` on your PC).
   - Waits for `backend` to become healthy (`depends_on: condition: service_healthy`) before starting.
   - **Reverse proxy (`nginx.conf`)**: Any request from the browser to `http://localhost:3000/api/...` is forwarded by Nginx to `http://backend:5000` inside Docker (with a 120s timeout so website scans don't time out). All React page routes fall back to `index.html`.

### Run with Docker

Make sure **Docker Desktop** is running, then run from the project root:

```powershell
docker compose up -d --build
```

- Open the app: **http://localhost:3000**
- Check container status: `docker compose ps`
- View logs: `docker compose logs -f`
- Stop containers: `docker compose down`

## Run Locally (Without Docker)

If you prefer running Python and Node directly (stop Docker first with `docker compose down` so ports `3000` and `5000` are free):

**Terminal 1 - Backend:**
```powershell
pip install -r backend/requirements.txt
python backend/run.py
```

**Terminal 2 - Frontend:**
```powershell
cd frontend-react
npm install
npm run dev
```

Open **http://localhost:3000** (Vite proxies `/api` requests to `http://localhost:5000`).

## Deploy Frontend on Netlify

The frontend is ready for Netlify using `netlify.toml` at the repo root and `frontend-react/public/_redirects`:

1. Connect this GitHub repository in **Netlify** -> **Add new site**.
2. Netlify automatically detects `netlify.toml`:
   - Base directory: `frontend-react`
   - Build command: `npm run build`
   - Publish directory: `dist`
3. In Netlify **Environment variables**, set `VITE_API_URL` to your hosted Flask backend URL (for example `https://your-backend.onrender.com`).
4. On your backend host, set `CORS_ORIGINS` to your Netlify site URL (for example `https://your-site.netlify.app`).

## Features

- **User Accounts**: Sign up and log in with hashed passwords and signed bearer tokens.
- **Passive Website Scanning**: Checks HTTPS, HTTP-to-HTTPS redirects, TLS certificates, security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy), cookie flags, third-party trackers, and privacy policies.
- **Scores**: Computes Security, Privacy, and Trust scores out of 100.
- **PDF Reports**: Generates and downloads ReportLab PDF reports with executive summary, scores, findings, and before/after comparison.
- **Per-User History & Before/After Comparison**: Stores scan history per user per website and automatically compares scores and resolved/new/modified findings when the same website is rescanned.

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/health` | Health check |
| POST | `/api/auth/register` | Create an account |
| POST | `/api/auth/login` | Sign in and get bearer token |
| GET | `/api/auth/me` | Get current user |
| POST | `/api/scan` | Scan a website |
| GET | `/api/scans` | List user's completed scans |
| GET | `/api/scans/:id` | Get scan details and previous comparison |
| GET | `/api/dashboard` | User dashboard stats |
| GET | `/api/scans/:id/findings` | Get scan findings |
| POST | `/api/scans/:id/explain` | Generate optional AI explanations |
| POST | `/api/scans/:id/report` | Generate PDF report |
| GET | `/api/scans/:id/report/download` | Download PDF report |
| GET | `/api/reassess/websites` | List rescanned websites |
| POST | `/api/reassess` | Compare two scans of a website |
| GET | `/api/history` | User's per-website history and trends |

## Tech Stack

- **Frontend**: React, Vite, React Router, Recharts, Axios
- **Backend**: Flask, Flask-CORS, Werkzeug, itsdangerous
- **Database**: SQLite + SQLAlchemy (MySQL reference schema in `database/`)
- **Scanning & Reports**: requests, BeautifulSoup, ssl, ReportLab
- **Deployment**: Docker, Docker Compose, Nginx, Netlify

## Environment Variables

Optional `.env` in `backend/`:
```env
SECRET_KEY=your_secret_key
CORS_ORIGINS=https://your-site.netlify.app
GROQ_API_KEY=your_groq_key_here
```

## Team

| Name | Work |
|------|------|
| Vaishnavi | Frontend (React) + Backend API |
| Aishwarya | Database Schema |
| Aditi | Backend Modules |
