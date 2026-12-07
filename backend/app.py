# Flask backend for ThreatGuard
# handles auth, website scanning, history, comparison, PDF reports, and workspace endpoints
from datetime import datetime
from functools import wraps
import os
import re
import sys
import time

from flask import Flask, request, jsonify, g, send_file
from flask_cors import CORS
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from sqlalchemy import or_
from werkzeug.security import generate_password_hash, check_password_hash

# allow imports from threatguard folder
_THREATGUARD_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'threatguard'))
if _THREATGUARD_DIR not in sys.path:
    sys.path.insert(0, _THREATGUARD_DIR)

from database.db import init_db, get_session
from database.models import (
    User, Website, Scan, Finding, Report,
    WorkspaceSetting, WorkspaceTicket, RiskState,
)
from modules.security_scanner import run_security_scan
from modules.privacy_analyzer import run_privacy_scan
from modules.scoring_engine import calculate_scores, get_severity_distribution, top_recommendations
from modules.ai_explainer import is_ai_available, explain_all_findings
from modules.report_generator import generate_pdf_report
from modules.reassessment import get_scans_for_url, compare_scans
from utils.validators import validate_url, sanitise_url
from utils.helpers import severity_color, score_color, score_label, get_domain

app = Flask(__name__)
default_origins = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "https://threatguard-security-analysis.netlify.app",
]
extra_origins = [
    o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()
]
CORS(
    app,
    origins=default_origins + extra_origins,
    expose_headers=["Content-Disposition"],
)

SECRET_KEY = os.environ.get("SECRET_KEY", "threatguard-dev-secret-key-2026")
_serializer = URLSafeTimedSerializer(SECRET_KEY)
_TOKEN_MAX_AGE = 7 * 24 * 60 * 60  # 7 days
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# create tables if they dont exist
init_db()


def _create_token(user_id: int) -> str:
    return _serializer.dumps({"user_id": user_id}, salt="threatguard-auth")


def _verify_token(token: str) -> int | None:
    try:
        data = _serializer.loads(token, salt="threatguard-auth", max_age=_TOKEN_MAX_AGE)
        return data.get("user_id")
    except (BadSignature, SignatureExpired):
        return None


def _serialize_dates(obj):
    if isinstance(obj, dict):
        return {k: _serialize_dates(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_serialize_dates(i) for i in obj]
    if hasattr(obj, "isoformat"):
        return obj.isoformat()
    return obj


def _user_dict(user: User) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        token = ""
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
        elif request.args.get("token"):
            token = request.args.get("token", "").strip()

        if not token:
            return jsonify({"error": "Authentication required. Please log in."}), 401

        user_id = _verify_token(token)
        if not user_id:
            return jsonify({"error": "Session expired or invalid. Please log in again."}), 401

        db = get_session()
        try:
            user = db.query(User).filter_by(id=user_id).first()
            if not user:
                return jsonify({"error": "User account not found."}), 401
            g.current_user = _user_dict(user)
            g.user_id = user.id
        finally:
            db.close()

        return fn(*args, **kwargs)
    return wrapper


def _get_user_scan(db, scan_id: int, user_id: int) -> Scan | None:
    return (
        db.query(Scan)
        .join(Website, Scan.website_id == Website.id)
        .filter(Scan.id == scan_id, Website.user_id == user_id)
        .first()
    )


def _get_previous_scan(db, website_id: int, current_scan: Scan) -> Scan | None:
    return (
        db.query(Scan)
        .filter(
            Scan.website_id == website_id,
            Scan.scan_status == "completed",
            Scan.id < current_scan.id,
        )
        .order_by(Scan.scan_date.desc(), Scan.id.desc())
        .first()
    )


def _find_or_create_website(db, user_id: int, norm_url: str) -> Website:
    variants = [norm_url, norm_url.rstrip("/"), norm_url.rstrip("/") + "/"]
    website = (
        db.query(Website)
        .filter(Website.user_id == user_id, Website.website_url.in_(variants))
        .first()
    )
    if not website:
        website = Website(user_id=user_id, website_url=norm_url)
        db.add(website)
        db.commit()
        db.refresh(website)
    elif website.website_url != norm_url:
        website.website_url = norm_url
        db.commit()
    return website


# Health
@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "version": "1.0.0"})


# Auth routes
@app.route("/api/auth/register", methods=["POST"])
def register():
    data = request.get_json(force=True) or {}
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if len(username) < 3:
        return jsonify({"error": "Username must be at least 3 characters"}), 400
    if not _EMAIL_RE.match(email):
        return jsonify({"error": "Enter a valid email address"}), 400
    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters"}), 400

    db = get_session()
    try:
        existing = db.query(User).filter(
            or_(User.username == username, User.email == email)
        ).first()
        if existing:
            if existing.username == username:
                return jsonify({"error": "Username is already taken"}), 409
            return jsonify({"error": "Email is already registered"}), 409

        user = User(
            username=username,
            email=email,
            password_hash=generate_password_hash(password),
        )
        db.add(user)
        db.commit()
        db.refresh(user)

        token = _create_token(user.id)
        return jsonify({
            "token": token,
            "access_token": token,
            "token_type": "Bearer",
            "user": _user_dict(user),
        }), 201
    finally:
        db.close()


@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json(force=True) or {}
    identifier = (data.get("identifier") or data.get("username") or data.get("email") or "").strip()
    password = data.get("password") or ""

    if not identifier or not password:
        return jsonify({"error": "Username/email and password are required"}), 400

    db = get_session()
    try:
        user = db.query(User).filter(
            or_(User.username == identifier, User.email == identifier.lower())
        ).first()
        if not user or not check_password_hash(user.password_hash, password):
            return jsonify({"error": "Invalid username/email or password"}), 401

        token = _create_token(user.id)
        return jsonify({
            "token": token,
            "access_token": token,
            "token_type": "Bearer",
            "user": _user_dict(user),
        })
    finally:
        db.close()


@app.route("/api/auth/me", methods=["GET"])
@require_auth
def me():
    return jsonify({"user": g.current_user})


# Scan Website (user-scoped, auto-compares if same site scanned before)
@app.route("/api/scan", methods=["POST"])
@require_auth
def scan():
    data = request.get_json(force=True) or {}
    raw_url = data.get("url", "").strip()
    if not raw_url:
        return jsonify({"error": "URL is required"}), 400

    valid, result = validate_url(raw_url)
    if not valid:
        return jsonify({"error": result}), 422

    url = result
    norm_url = sanitise_url(url)
    user_id = g.current_user["id"]

    db = get_session()
    try:
        website = _find_or_create_website(db, user_id, norm_url)

        prev_scan = (
            db.query(Scan)
            .filter(Scan.website_id == website.id, Scan.scan_status == "completed")
            .order_by(Scan.scan_date.desc(), Scan.id.desc())
            .first()
        )

        scan_obj = Scan(website_id=website.id, scan_status="running")
        db.add(scan_obj)
        db.commit()
        db.refresh(scan_obj)

        start = time.time()
        sec_findings = run_security_scan(url)
        priv_findings = run_privacy_scan(url)
        all_findings = sec_findings + priv_findings

        scores = calculate_scores(all_findings)
        duration = time.time() - start

        scan_obj.security_score = scores["security_score"]
        scan_obj.privacy_score = scores["privacy_score"]
        scan_obj.trust_score = scores["trust_score"]
        scan_obj.scan_status = "completed"
        scan_obj.scan_duration = round(duration, 2)
        scan_obj.total_findings = len(all_findings)

        for f in all_findings:
            db.add(Finding(
                scan_id=scan_obj.id,
                finding_name=f.get("finding_name", ""),
                category=f.get("category", ""),
                severity=f.get("severity", ""),
                confidence=f.get("confidence", ""),
                evidence=f.get("evidence", ""),
                impact=f.get("impact", ""),
                recommendation=f.get("recommendation", ""),
            ))

        db.commit()
        db.refresh(scan_obj)

        comparison = None
        if prev_scan:
            comparison = _serialize_dates(
                compare_scans(prev_scan.id, scan_obj.id, user_id=user_id)
            )

        return jsonify({
            "scan_id": scan_obj.id,
            "url": norm_url,
            "domain": get_domain(norm_url),
            "security_score": round(scores["security_score"], 1),
            "privacy_score": round(scores["privacy_score"], 1),
            "trust_score": round(scores["trust_score"], 1),
            "total_findings": len(all_findings),
            "scan_duration": round(duration, 2),
            "scan_date": scan_obj.scan_date.isoformat(),
            "findings": all_findings,
            "severity_distribution": get_severity_distribution(all_findings),
            "top_recommendations": top_recommendations(all_findings),
            "previous_comparison": comparison,
        })
    except Exception as e:
        if "scan_obj" in locals():
            scan_obj.scan_status = "failed"
            db.commit()
        return jsonify({"error": str(e)}), 500
    finally:
        db.close()


# Get Scan Result
@app.route("/api/scans/<int:scan_id>", methods=["GET"])
@require_auth
def get_scan(scan_id):
    user_id = g.current_user["id"]
    db = get_session()
    try:
        scan_obj = _get_user_scan(db, scan_id, user_id)
        if not scan_obj:
            return jsonify({"error": "Scan not found"}), 404

        findings = db.query(Finding).filter_by(scan_id=scan_id).all()
        findings_list = [
            {
                "id": f.id,
                "finding_name": f.finding_name,
                "category": f.category,
                "severity": f.severity,
                "confidence": f.confidence,
                "evidence": f.evidence,
                "impact": f.impact,
                "recommendation": f.recommendation,
                "ai_explanation": f.ai_explanation,
                "severity_color": severity_color(f.severity),
            }
            for f in findings
        ]

        website = scan_obj.website
        prev_scan = _get_previous_scan(db, scan_obj.website_id, scan_obj) if scan_obj.scan_status == "completed" else None
        prev_comp = None
        if prev_scan:
            prev_comp = _serialize_dates(
                compare_scans(prev_scan.id, scan_obj.id, user_id=user_id)
            )

        return jsonify({
            "scan_id": scan_obj.id,
            "url": website.website_url if website else "",
            "domain": get_domain(website.website_url) if website else "",
            "security_score": scan_obj.security_score,
            "privacy_score": scan_obj.privacy_score,
            "trust_score": scan_obj.trust_score,
            "total_findings": scan_obj.total_findings,
            "scan_duration": scan_obj.scan_duration,
            "scan_date": scan_obj.scan_date.isoformat() if scan_obj.scan_date else None,
            "scan_status": scan_obj.scan_status,
            "findings": findings_list,
            "previous_comparison": prev_comp,
        })
    finally:
        db.close()


# Recent Scans for logged-in user
@app.route("/api/scans", methods=["GET"])
@require_auth
def list_scans():
    user_id = g.current_user["id"]
    db = get_session()
    try:
        scans = (
            db.query(Scan)
            .join(Website, Scan.website_id == Website.id)
            .filter(Website.user_id == user_id, Scan.scan_status == "completed")
            .order_by(Scan.scan_date.desc(), Scan.id.desc())
            .limit(50)
            .all()
        )
        result = []
        for s in scans:
            w = s.website
            result.append({
                "scan_id": s.id,
                "url": w.website_url if w else "",
                "domain": get_domain(w.website_url) if w else "",
                "security_score": round(s.security_score, 1),
                "privacy_score": round(s.privacy_score, 1),
                "trust_score": round(s.trust_score, 1),
                "total_findings": s.total_findings,
                "scan_date": s.scan_date.isoformat() if s.scan_date else None,
                "score_label": score_label(s.trust_score),
                "score_color": score_color(s.trust_score),
            })
        return jsonify(result)
    finally:
        db.close()


# Dashboard Stats for logged-in user
@app.route("/api/dashboard", methods=["GET"])
@require_auth
def dashboard():
    user_id = g.current_user["id"]
    db = get_session()
    try:
        completed = (
            db.query(Scan)
            .join(Website, Scan.website_id == Website.id)
            .filter(Website.user_id == user_id, Scan.scan_status == "completed")
            .order_by(Scan.scan_date.desc(), Scan.id.desc())
            .all()
        )
        total_scans = len(completed)
        total_sites = db.query(Website).filter(Website.user_id == user_id).count()

        scan_ids = [s.id for s in completed]
        all_findings = (
            db.query(Finding).filter(Finding.scan_id.in_(scan_ids)).all()
            if scan_ids else []
        )
        total_findings = len(all_findings)

        sev_dist = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
        for f in all_findings:
            sev_dist[f.severity] = sev_dist.get(f.severity, 0) + 1

        avg_security = 0.0
        avg_privacy = 0.0
        avg_trust = 0.0
        if completed:
            avg_security = sum(s.security_score for s in completed) / len(completed)
            avg_privacy = sum(s.privacy_score for s in completed) / len(completed)
            avg_trust = sum(s.trust_score for s in completed) / len(completed)

        last_scan = completed[0] if completed else None
        return jsonify({
            "total_scans": total_scans,
            "total_sites": total_sites,
            "total_findings": total_findings,
            "avg_security_score": round(avg_security, 1),
            "avg_privacy_score": round(avg_privacy, 1),
            "avg_trust_score": round(avg_trust, 1),
            "severity_distribution": sev_dist,
            "last_scan": {
                "scan_id": last_scan.id,
                "url": last_scan.website.website_url if last_scan.website else "",
                "scan_date": last_scan.scan_date.isoformat() if last_scan.scan_date else None,
                "trust_score": round(last_scan.trust_score, 1),
            } if last_scan else None,
        })
    finally:
        db.close()


# Findings for Scan
@app.route("/api/scans/<int:scan_id>/findings", methods=["GET"])
@require_auth
def get_findings(scan_id):
    user_id = g.current_user["id"]
    db = get_session()
    try:
        scan_obj = _get_user_scan(db, scan_id, user_id)
        if not scan_obj:
            return jsonify({"error": "Scan not found"}), 404

        category = request.args.get("category")
        query = db.query(Finding).filter_by(scan_id=scan_id)
        if category:
            query = query.filter_by(category=category)
        findings = query.all()
        return jsonify([
            {
                "id": f.id,
                "finding_name": f.finding_name,
                "category": f.category,
                "severity": f.severity,
                "confidence": f.confidence,
                "evidence": f.evidence,
                "impact": f.impact,
                "recommendation": f.recommendation,
                "ai_explanation": f.ai_explanation,
                "severity_color": severity_color(f.severity),
            }
            for f in findings
        ])
    finally:
        db.close()


# AI Explain
@app.route("/api/scans/<int:scan_id>/explain", methods=["POST"])
@require_auth
def ai_explain(scan_id):
    if not is_ai_available():
        return jsonify({"error": "AI explanations unavailable (no GROQ_API_KEY set)"}), 503

    user_id = g.current_user["id"]
    db = get_session()
    try:
        scan_obj = _get_user_scan(db, scan_id, user_id)
        if not scan_obj:
            return jsonify({"error": "Scan not found"}), 404

        findings = db.query(Finding).filter_by(scan_id=scan_id).all()
        if not findings:
            return jsonify({"error": "No findings for this scan"}), 404

        findings_dicts = [
            {
                "finding_name": f.finding_name,
                "category": f.category,
                "severity": f.severity,
                "evidence": f.evidence,
                "impact": f.impact,
                "recommendation": f.recommendation,
            }
            for f in findings
        ]

        explained = explain_all_findings(findings_dicts)
        result = []
        for idx, f in enumerate(findings):
            explanation = explained.get(idx, "")
            f.ai_explanation = explanation
            result.append({
                "id": f.id,
                "finding_name": f.finding_name,
                "ai_explanation": explanation,
            })
        db.commit()

        return jsonify(result)
    finally:
        db.close()


# Reassessment & Before/After Comparison
@app.route("/api/reassess/websites", methods=["GET"])
@require_auth
def reassess_websites():
    user_id = g.current_user["id"]
    db = get_session()
    try:
        websites = db.query(Website).filter(Website.user_id == user_id).all()
        items = []
        for w in websites:
            scans = (
                db.query(Scan)
                .filter(Scan.website_id == w.id, Scan.scan_status == "completed")
                .order_by(Scan.scan_date.desc(), Scan.id.desc())
                .all()
            )
            if scans:
                items.append({
                    "website_id": w.id,
                    "url": w.website_url,
                    "domain": get_domain(w.website_url),
                    "scan_count": len(scans),
                    "last_scan": scans[0].scan_date.isoformat() if scans[0].scan_date else None,
                    "last_trust_score": round(scans[0].trust_score, 1),
                })
        items.sort(key=lambda x: x["scan_count"], reverse=True)
        return jsonify(items)
    finally:
        db.close()


@app.route("/api/reassess", methods=["POST"])
@require_auth
def reassess():
    data = request.get_json(force=True) or {}
    url = data.get("url", "").strip()
    scan_id_1 = data.get("scan_id_1")
    scan_id_2 = data.get("scan_id_2")
    user_id = g.current_user["id"]

    try:
        if url:
            scans_raw = get_scans_for_url(url, user_id=user_id)
            scans = []
            for s in scans_raw:
                sd = dict(s)
                if hasattr(sd.get("scan_date"), "isoformat"):
                    sd["scan_date"] = sd["scan_date"].isoformat()
                sd["scan_id"] = sd.pop("id", sd.get("scan_id"))
                scans.append(sd)
            return jsonify({"scans": scans})
        elif scan_id_1 and scan_id_2:
            result = compare_scans(int(scan_id_1), int(scan_id_2), user_id=user_id)
            if result.get("error"):
                return jsonify(result), 404
            return jsonify(_serialize_dates(result))
        else:
            return jsonify({"error": "Provide url or both scan_id_1 and scan_id_2"}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# PDF Report Generation & Download
def _build_scan_pdf(db, scan_obj: Scan, user: dict) -> str:
    findings = db.query(Finding).filter_by(scan_id=scan_obj.id).all()
    findings_dicts = [
        {
            "finding_name": f.finding_name,
            "category": f.category,
            "severity": f.severity,
            "confidence": f.confidence,
            "evidence": f.evidence,
            "impact": f.impact,
            "recommendation": f.recommendation,
            "ai_explanation": f.ai_explanation or "",
        }
        for f in findings
    ]

    website = scan_obj.website
    url = website.website_url if website else ""

    prev_scan = _get_previous_scan(db, scan_obj.website_id, scan_obj)
    comp = None
    if prev_scan:
        comp = compare_scans(prev_scan.id, scan_obj.id, user_id=user["id"])

    return generate_pdf_report(
        url=url,
        scan_id=scan_obj.id,
        scan_date=scan_obj.scan_date,
        security_score=scan_obj.security_score,
        privacy_score=scan_obj.privacy_score,
        trust_score=scan_obj.trust_score,
        findings=findings_dicts,
        username=user["username"],
        user_email=user["email"],
        scan_duration=scan_obj.scan_duration,
        comparison=comp,
    )


@app.route("/api/scans/<int:scan_id>/report", methods=["POST"])
@require_auth
def generate_report(scan_id):
    user = g.current_user
    db = get_session()
    try:
        scan_obj = _get_user_scan(db, scan_id, user["id"])
        if not scan_obj:
            return jsonify({"error": "Scan not found"}), 404

        path = _build_scan_pdf(db, scan_obj, user)
        report = Report(scan_id=scan_id, report_path=path)
        db.add(report)
        db.commit()
        db.refresh(report)

        return jsonify({
            "report_id": report.id,
            "filename": os.path.basename(path),
            "report_path": path,
            "download_url": f"/api/scans/{scan_id}/report/download",
            "message": "Report generated successfully",
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        db.close()


@app.route("/api/scans/<int:scan_id>/report/download", methods=["GET"])
@require_auth
def download_report(scan_id):
    user = g.current_user
    db = get_session()
    try:
        scan_obj = _get_user_scan(db, scan_id, user["id"])
        if not scan_obj:
            return jsonify({"error": "Scan not found"}), 404

        path = _build_scan_pdf(db, scan_obj, user)
        report = Report(scan_id=scan_id, report_path=path)
        db.add(report)
        db.commit()

        return send_file(
            path,
            as_attachment=True,
            download_name=os.path.basename(path),
            mimetype="application/pdf",
        )
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        db.close()


# History (per user, per website, with before/after trend)
@app.route("/api/history", methods=["GET"])
@require_auth
def history():
    user_id = g.current_user["id"]
    db = get_session()
    try:
        websites = db.query(Website).filter(Website.user_id == user_id).all()
        result = []
        for w in websites:
            scans = (
                db.query(Scan)
                .filter_by(website_id=w.id, scan_status="completed")
                .order_by(Scan.scan_date.desc(), Scan.id.desc())
                .all()
            )
            if not scans:
                continue

            latest = scans[0]
            previous = scans[1] if len(scans) >= 2 else None
            trust_delta = round(latest.trust_score - previous.trust_score, 1) if previous else None

            if trust_delta is None:
                trend = "single"
            elif trust_delta > 0:
                trend = "improved"
            elif trust_delta < 0:
                trend = "degraded"
            else:
                trend = "unchanged"

            result.append({
                "website_id": w.id,
                "url": w.website_url,
                "domain": get_domain(w.website_url),
                "scan_count": len(scans),
                "last_scan": latest.scan_date.isoformat() if latest.scan_date else None,
                "last_trust_score": round(latest.trust_score, 1),
                "previous_trust_score": round(previous.trust_score, 1) if previous else None,
                "trust_delta": trust_delta,
                "quality_trend": trend,
                "scans": [
                    {
                        "scan_id": s.id,
                        "scan_date": s.scan_date.isoformat() if s.scan_date else None,
                        "security_score": round(s.security_score, 1),
                        "privacy_score": round(s.privacy_score, 1),
                        "trust_score": round(s.trust_score, 1),
                        "total_findings": s.total_findings,
                        "score_label": score_label(s.trust_score),
                    }
                    for s in scans
                ],
            })
        result.sort(key=lambda x: x["last_scan"] or "", reverse=True)
        return jsonify(result)
    finally:
        db.close()


# Workspace settings, tickets & risk states
@app.route("/api/settings", methods=["GET", "PUT"])
@require_auth
def workspace_settings():
    db = get_session()
    try:
        setting = db.query(WorkspaceSetting).filter_by(user_id=g.user_id).first()
        if not setting:
            user = db.query(User).filter_by(id=g.user_id).first()
            setting = WorkspaceSetting(
                user_id=g.user_id,
                primary_contact=user.email if user else "",
            )
            db.add(setting)
            db.commit()
            db.refresh(setting)
        if request.method == "PUT":
            data = request.get_json(silent=True) or {}
            if "workspace_name" in data:
                setting.workspace_name = str(data["workspace_name"])[:120]
            if "primary_contact" in data:
                setting.primary_contact = str(data["primary_contact"])[:120]
            for key, field in (
                ("email_notifications", "email_notifications"),
                ("privacy_checks", "privacy_checks"),
                ("owasp_references", "owasp_references"),
            ):
                if key in data:
                    setattr(setting, field, bool(data[key]))
            db.commit()
        return jsonify({
            "workspace_name": setting.workspace_name,
            "primary_contact": setting.primary_contact,
            "email_notifications": setting.email_notifications,
            "privacy_checks": setting.privacy_checks,
            "owasp_references": setting.owasp_references,
        })
    finally:
        db.close()


@app.route("/api/tickets", methods=["GET", "POST"])
@require_auth
def workspace_tickets():
    db = get_session()
    try:
        if request.method == "POST":
            data = request.get_json(silent=True) or {}
            subject = str(data.get("subject", "")).strip()
            area = str(data.get("area", "Security")).strip()
            if not subject or len(subject) > 200:
                return jsonify({"error": "Ticket subject must be between 1 and 200 characters."}), 400
            if area not in {"Security", "Privacy", "Other"}:
                return jsonify({"error": "Choose Security, Privacy, or Other for the ticket area."}), 400
            user = db.query(User).filter_by(id=g.user_id).first()
            now = datetime.utcnow()
            ticket = WorkspaceTicket(
                user_id=g.user_id,
                subject=subject,
                area=area,
                owner=user.username if user else "Workspace",
                created_at=now,
                updated_at=now,
            )
            db.add(ticket)
            db.commit()
            db.refresh(ticket)
            return jsonify({
                "id": f"WS-{ticket.id}",
                "ticket_id": ticket.id,
                "subject": ticket.subject,
                "area": ticket.area,
                "owner": ticket.owner,
                "status": ticket.status,
                "updated": ticket.updated_at.isoformat() if ticket.updated_at else None,
            }), 201

        tickets = (
            db.query(WorkspaceTicket)
            .filter_by(user_id=g.user_id)
            .order_by(WorkspaceTicket.created_at.desc())
            .all()
        )
        return jsonify([
            {
                "id": f"WS-{item.id}",
                "ticket_id": item.id,
                "subject": item.subject,
                "area": item.area,
                "owner": item.owner,
                "status": item.status,
                "updated": item.updated_at.isoformat() if item.updated_at else None,
            }
            for item in tickets
        ])
    finally:
        db.close()


@app.route("/api/tickets/<int:ticket_id>", methods=["PATCH"])
@require_auth
def update_workspace_ticket(ticket_id):
    data = request.get_json(silent=True) or {}
    status = str(data.get("status", ""))
    if status not in {"Open", "In progress", "Resolved"}:
        return jsonify({"error": "Ticket status must be Open, In progress, or Resolved."}), 400
    db = get_session()
    try:
        ticket = db.query(WorkspaceTicket).filter_by(id=ticket_id, user_id=g.user_id).first()
        if not ticket:
            return jsonify({"error": "Ticket not found."}), 404
        ticket.status = status
        ticket.updated_at = datetime.utcnow()
        db.commit()
        return jsonify({
            "id": f"WS-{ticket.id}",
            "ticket_id": ticket.id,
            "subject": ticket.subject,
            "area": ticket.area,
            "owner": ticket.owner,
            "status": ticket.status,
            "updated": ticket.updated_at.isoformat(),
        })
    finally:
        db.close()


@app.route("/api/risk-states", methods=["GET", "PUT"])
@require_auth
def risk_states():
    db = get_session()
    try:
        if request.method == "GET":
            rows = db.query(RiskState).filter_by(user_id=g.user_id).all()
            return jsonify({str(row.finding_id): row.status for row in rows})
        data = request.get_json(silent=True) or {}
        try:
            finding_id = int(data.get("finding_id"))
        except (TypeError, ValueError):
            return jsonify({"error": "A valid finding_id is required."}), 400
        status = str(data.get("status", ""))
        if status not in {"Open", "Review", "Accepted", "Resolved"}:
            return jsonify({"error": "Choose Open, Review, Accepted, or Resolved."}), 400
        owned = (
            db.query(Finding.id)
            .join(Scan)
            .join(Website)
            .filter(Finding.id == finding_id, Website.user_id == g.user_id)
            .first()
        )
        if not owned:
            return jsonify({"error": "Finding not found."}), 404
        state = db.query(RiskState).filter_by(user_id=g.user_id, finding_id=finding_id).first()
        if not state:
            state = RiskState(user_id=g.user_id, finding_id=finding_id)
            db.add(state)
        state.status = status
        state.updated_at = datetime.utcnow()
        db.commit()
        return jsonify({
            "finding_id": finding_id,
            "status": state.status,
            "updated_at": state.updated_at.isoformat(),
        })
    finally:
        db.close()


if __name__ == "__main__":
    app.run(
        debug=os.environ.get("FLASK_DEBUG", "0") == "1",
        host=os.environ.get("HOST", "0.0.0.0"),
        port=int(os.environ.get("PORT", "5000")),
    )