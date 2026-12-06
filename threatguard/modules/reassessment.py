"""
Reassessment module for THREATGUARD.

Compares two scans of the same website and identifies:
  - Resolved findings (present in old scan, absent in new scan)
  - New findings    (absent in old scan, present in new scan)
  - Remaining findings (present in both scans)
  - Changed findings (severity or evidence changed between scans)
  - Score deltas and overall before/after quality assessment
"""
from __future__ import annotations
from database.db import get_session
from database.models import Scan, Finding, Website
from utils.helpers import score_label, severity_order
from utils.validators import sanitise_url


def _url_variants(url: str) -> list[str]:
    """Return normalized and trailing-slash variants for matching stored URLs."""
    raw = (url or "").strip()
    if not raw:
        return []
    norm = sanitise_url(raw)
    variants = {raw, raw.rstrip("/"), norm, norm.rstrip("/"), norm.rstrip("/") + "/"}
    return [v for v in variants if v]


def _count_severities(findings: list[dict]) -> dict[str, int]:
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for f in findings:
        sev = f.get("severity", "Informational")
        if sev in counts:
            counts[sev] += 1
    return counts


def get_scans_for_url(url: str, user_id: int | None = None) -> list[dict]:
    """
    Return all completed scans for a given URL (optionally scoped to a user),
    ordered newest first.
    """
    db = get_session()
    try:
        variants = _url_variants(url)
        if not variants:
            return []

        query = db.query(Website).filter(Website.website_url.in_(variants))
        if user_id is not None:
            query = query.filter(Website.user_id == user_id)

        websites = query.all()
        website_ids = [w.id for w in websites]
        if not website_ids:
            return []

        scans = (
            db.query(Scan)
            .filter(
                Scan.website_id.in_(website_ids),
                Scan.scan_status == "completed",
            )
            .order_by(Scan.scan_date.desc(), Scan.id.desc())
            .all()
        )

        return [
            {
                "id": s.id,
                "website_id": s.website_id,
                "url": s.website.website_url if s.website else url,
                "scan_date": s.scan_date,
                "security_score": round(s.security_score, 1),
                "privacy_score": round(s.privacy_score, 1),
                "trust_score": round(s.trust_score, 1),
                "total_findings": s.total_findings,
                "scan_duration": s.scan_duration,
                "score_label": score_label(s.trust_score),
            }
            for s in scans
        ]
    finally:
        db.close()


def get_findings_for_scan(scan_id: int) -> list[dict]:
    """Return all findings for a given scan ID."""
    db = get_session()
    try:
        findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
        return [
            {
                "id": f.id,
                "finding_name": f.finding_name,
                "category": f.category,
                "severity": f.severity,
                "confidence": f.confidence,
                "evidence": f.evidence,
                "impact": f.impact,
                "recommendation": f.recommendation,
            }
            for f in findings
        ]
    finally:
        db.close()


def compare_scans(
    old_scan_id: int,
    new_scan_id: int,
    user_id: int | None = None,
    auto_order: bool = True,
) -> dict:
    """
    Compare two scans and return a detailed before/after comparison report.
    """
    db = get_session()
    try:
        old_scan = db.query(Scan).filter(Scan.id == old_scan_id).first()
        new_scan = db.query(Scan).filter(Scan.id == new_scan_id).first()

        if not old_scan or not new_scan:
            return {"error": "One or both scans not found."}

        if user_id is not None:
            old_owner = old_scan.website.user_id if old_scan.website else None
            new_owner = new_scan.website.user_id if new_scan.website else None
            if old_owner != user_id or new_owner != user_id:
                return {"error": "Access denied for one or both scans."}

        # Keep chronological order (older scan = Before, newer scan = After)
        if auto_order and old_scan.scan_date and new_scan.scan_date:
            if (old_scan.scan_date, old_scan.id) > (new_scan.scan_date, new_scan.id):
                old_scan, new_scan = new_scan, old_scan

        old_url = old_scan.website.website_url if old_scan.website else ""
        new_url = new_scan.website.website_url if new_scan.website else ""
        same_website = sanitise_url(old_url) == sanitise_url(new_url)

        old_findings = get_findings_for_scan(old_scan.id)
        new_findings = get_findings_for_scan(new_scan.id)

        old_by_name = {f["finding_name"]: f for f in old_findings}
        new_by_name = {f["finding_name"]: f for f in new_findings}

        old_names = set(old_by_name.keys())
        new_names = set(new_by_name.keys())

        resolved_names = old_names - new_names
        new_names_only = new_names - old_names
        remaining_names = old_names & new_names

        resolved = sorted(
            [old_by_name[name] for name in resolved_names],
            key=lambda f: severity_order(f.get("severity", "Informational")),
        )
        new_only = sorted(
            [new_by_name[name] for name in new_names_only],
            key=lambda f: severity_order(f.get("severity", "Informational")),
        )
        remaining = sorted(
            [new_by_name[name] for name in remaining_names],
            key=lambda f: severity_order(f.get("severity", "Informational")),
        )

        # Track findings present in both scans whose severity or evidence changed
        changed = []
        for name in sorted(remaining_names):
            prev_f = old_by_name[name]
            curr_f = new_by_name[name]
            if (
                prev_f.get("severity") != curr_f.get("severity")
                or (prev_f.get("evidence") or "") != (curr_f.get("evidence") or "")
            ):
                changed.append({
                    "finding_name": name,
                    "category": curr_f.get("category", ""),
                    "before_severity": prev_f.get("severity", ""),
                    "after_severity": curr_f.get("severity", ""),
                    "before_evidence": prev_f.get("evidence", ""),
                    "after_evidence": curr_f.get("evidence", ""),
                })

        security_delta = round(new_scan.security_score - old_scan.security_score, 1)
        privacy_delta = round(new_scan.privacy_score - old_scan.privacy_score, 1)
        trust_delta = round(new_scan.trust_score - old_scan.trust_score, 1)
        findings_delta = (new_scan.total_findings or 0) - (old_scan.total_findings or 0)

        resolved_issues = [f for f in resolved if f.get("severity") != "Informational"]
        new_issues = [f for f in new_only if f.get("severity") != "Informational"]

        if trust_delta > 0 or (trust_delta == 0 and len(resolved_issues) > len(new_issues)):
            quality_status = "improved"
        elif trust_delta < 0 or (trust_delta == 0 and len(new_issues) > len(resolved_issues)):
            quality_status = "degraded"
        else:
            quality_status = "unchanged"

        if quality_status == "improved":
            quality_summary = (
                f"Quality improved: Trust score increased from {old_scan.trust_score:.1f} "
                f"to {new_scan.trust_score:.1f} (+{trust_delta:.1f}), "
                f"with {len(resolved_issues)} issue(s) resolved."
            )
        elif quality_status == "degraded":
            quality_summary = (
                f"Quality degraded: Trust score changed from {old_scan.trust_score:.1f} "
                f"to {new_scan.trust_score:.1f} ({trust_delta:+.1f}), "
                f"with {len(new_issues)} new issue(s) detected."
            )
        else:
            quality_summary = (
                f"Quality unchanged: Trust score remained at {new_scan.trust_score:.1f} "
                f"with the same security and privacy posture."
            )

        return {
            "url": new_url or old_url,
            "same_website": same_website,
            "old_scan": {
                "id": old_scan.id,
                "date": old_scan.scan_date,
                "security_score": round(old_scan.security_score, 1),
                "privacy_score": round(old_scan.privacy_score, 1),
                "trust_score": round(old_scan.trust_score, 1),
                "total_findings": old_scan.total_findings,
                "rating": score_label(old_scan.trust_score),
            },
            "new_scan": {
                "id": new_scan.id,
                "date": new_scan.scan_date,
                "security_score": round(new_scan.security_score, 1),
                "privacy_score": round(new_scan.privacy_score, 1),
                "trust_score": round(new_scan.trust_score, 1),
                "total_findings": new_scan.total_findings,
                "rating": score_label(new_scan.trust_score),
            },
            "resolved": resolved,
            "new_findings": new_only,
            "remaining": remaining,
            "changed": changed,
            "resolved_issues_count": len(resolved_issues),
            "new_issues_count": len(new_issues),
            "old_severity_counts": _count_severities(old_findings),
            "new_severity_counts": _count_severities(new_findings),
            "security_delta": security_delta,
            "privacy_delta": privacy_delta,
            "trust_delta": trust_delta,
            "findings_delta": findings_delta,
            "quality_status": quality_status,
            "quality_summary": quality_summary,
        }
    finally:
        db.close()
