# ThreatGuard - Threat Detection & Security Analysis System

A web app that scans websites for security vulnerabilities and privacy issues. Built with React frontend, Flask backend, and SQLite database.

## Project Structure

```
├── backend/              # Flask API server
│   ├── app.py            # API routes and auth
│   ├── run.py            # start the server
│   ├── Dockerfile
│   └── requirements.txt  # python dependencies
│
├── frontend-react/       # React app (Vite)
│   ├── src/pages/        # dashboard, login, scan, results, history, reports, reassess
│   ├── src/context/      # auth state
│   ├── src/App.jsx       # main layout with sidebar
│   ├── src/api.js        # API calls to backend
│   ├── Dockerfile
│   └── package.json
│
├── threatguard/          # python scanning modules
│   ├── database/         # SQLAlchemy models
│   ├── modules/          # scanner, privacy analyzer, scoring, pdf, reassessment
│   ├── tests/            # unit tests
│   └── utils/            # helpers and validators
│
├── database/             # MySQL schema (reference)
│   ├── schema.sql
│   ├── seed.sql
│   ├── views.sql
│   ├── fix_guides.sql
│   └── queries.sql
│
└── docker-compose.yml
```

## Architecture

![ThreatGuard system architecture](docs/threatguard-architecture.png)

## Methodology / Workflow

![ThreatGuard methodology and workflow](docs/threatguard-methodology.png)

## How to Run

### Option 1: Local Setup

**Backend:**
```
pip install -r backend/requirements.txt
python backend/run.py
```
Server starts at http://localhost:5000

**Frontend:**
```
cd frontend-react
npm install
npm run dev
```
Opens at http://localhost:3000

Both need to be running at the same time. The frontend sends API requests to the backend through the Vite proxy.

### Option 2: Docker

```
docker compose up --build
```
Opens at http://localhost:3000 (Nginx serves the React build and proxies `/api` to the Flask container).

## What it Does

- User registration & login (all scan history and reports are private per user account)
- Scans any public website URL
- Checks HTTPS, TLS certificates, security headers (CSP, HSTS, etc.)
- Checks cookie security flags (Secure, HttpOnly, SameSite)
- Detects third-party trackers and analytics scripts
- Checks if the site has a privacy policy
- Calculates Security, Privacy, and Trust Scores out of 100
- Generates downloadable PDF reports for any scan
- Tracks scan history per user per website and compares Before vs After quality when a site is rescanned

## API Endpoints

| Method | URL | What it does |
|--------|-----|-------------|
| GET | `/api/health` | health check |
| POST | `/api/auth/register` | create user account |
| POST | `/api/auth/login` | sign in and get bearer token |
| GET | `/api/auth/me` | get current logged-in user |
| POST | `/api/scan` | scan a website |
| GET | `/api/scans` | list user's completed scans |
| GET | `/api/scans/:id` | get scan details and previous comparison |
| GET | `/api/dashboard` | user dashboard stats |
| GET | `/api/scans/:id/findings` | get findings for a scan |
| POST | `/api/scans/:id/explain` | add AI explanations (optional) |
| POST | `/api/scans/:id/report` | generate PDF report |
| GET | `/api/scans/:id/report/download` | download PDF report |
| GET | `/api/reassess/websites` | list rescanned websites |
| POST | `/api/reassess` | compare before and after scans |
| GET | `/api/history` | user's per-website scan history |

## Database

Uses SQLite with SQLAlchemy ORM. Tables: `users`, `websites`, `scans`, `findings`, `reports`, `workspace_settings`, `workspace_tickets`, `risk_states`.
Database file gets created automatically when you first run the backend.

MySQL reference schema is in the `database/` folder.

## Tech Stack

- **Frontend:** React, Vite, React Router, Recharts, Axios
- **Backend:** Flask, Flask-CORS, Werkzeug, itsdangerous
- **Database:** SQLite + SQLAlchemy
- **Scanning:** requests, BeautifulSoup, ssl module
- **Reports:** ReportLab
- **AI:** Groq API (optional - for explaining findings)

## Environment Variables

Create a `.env` file in `backend/` (optional):
```
GROQ_API_KEY=your_key_here
SECRET_KEY=your_secret_key
```

## Team

| Name | Work |
|------|------|
| Vaishnavi | Frontend (React) + Backend API |
| Aishwarya | Database Schema |
| Aditi | Backend Modules |
