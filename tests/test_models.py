"""
test_models.py – unit tests for app/models.py

Covers:
  TC-MD-01  Scan.to_dict returns all expected keys
  TC-MD-02  Scan.status default is 'pending'
  TC-MD-03  CrawledUrl.to_dict returns all expected keys
  TC-MD-04  Vulnerability.to_dict returns all expected keys and correct values
  TC-MD-05  Analytics.to_dict returns all expected keys
  TC-MD-06  ScanConfig.to_dict parses excluded_paths CSV correctly
  TC-MD-07  ScanConfig.to_dict parses modules_enabled JSON correctly
  TC-MD-08  Analytics.risk_score defaults to 0.0
  TC-MD-09  Scan cascade-deletes crawled URLs when scan deleted
  TC-MD-10  Scan cascade-deletes vulnerabilities when scan deleted
"""
import json
import pytest
from datetime import datetime

from app.models import Scan, CrawledUrl, Vulnerability, Analytics, ScanConfig


# ---------------------------------------------------------------------------
# TC-MD-01 / TC-MD-02  Scan model
# ---------------------------------------------------------------------------

def test_scan_to_dict_keys(db_session):
    """TC-MD-01: Scan.to_dict returns the required set of keys."""
    scan = Scan(target_url="http://example.com", status="pending")
    db_session.add(scan)
    db_session.commit()

    d = scan.to_dict()
    for key in ("id", "target_url", "start_time", "end_time", "status", "config"):
        assert key in d, f"Key '{key}' missing from Scan.to_dict()"


def test_scan_default_status(db_session):
    """TC-MD-02: Scan.status defaults to 'pending'."""
    scan = Scan(target_url="http://example.com")
    db_session.add(scan)
    db_session.commit()
    assert scan.status == "pending"


# ---------------------------------------------------------------------------
# TC-MD-03  CrawledUrl model
# ---------------------------------------------------------------------------

def test_crawled_url_to_dict_keys(db_session):
    """TC-MD-03: CrawledUrl.to_dict returns all required keys."""
    scan = Scan(target_url="http://example.com")
    db_session.add(scan)
    db_session.commit()

    cu = CrawledUrl(
        scan_id=scan.id, url="http://example.com/page",
        depth=1, forms_count=2, status_code=200
    )
    db_session.add(cu)
    db_session.commit()

    d = cu.to_dict()
    for key in ("id", "scan_id", "url", "depth", "forms_count", "status_code"):
        assert key in d


# ---------------------------------------------------------------------------
# TC-MD-04  Vulnerability model
# ---------------------------------------------------------------------------

def test_vulnerability_to_dict_values(db_session):
    """TC-MD-04: Vulnerability.to_dict returns correct field values."""
    scan = Scan(target_url="http://example.com")
    db_session.add(scan)
    db_session.commit()

    vuln = Vulnerability(
        scan_id=scan.id,
        vuln_type="SQL Injection (Error-Based)",
        url="http://example.com/item",
        parameter="id",
        severity="Critical",
        evidence="sqlite3.OperationalError detected",
        remediation="Use parameterized queries",
    )
    db_session.add(vuln)
    db_session.commit()

    d = vuln.to_dict()
    assert d["vuln_type"] == "SQL Injection (Error-Based)"
    assert d["severity"] == "Critical"
    assert d["parameter"] == "id"
    assert "remediation" in d


# ---------------------------------------------------------------------------
# TC-MD-05  Analytics model
# ---------------------------------------------------------------------------

def test_analytics_to_dict_keys(db_session):
    """TC-MD-05: Analytics.to_dict returns all required keys."""
    scan = Scan(target_url="http://example.com")
    db_session.add(scan)
    db_session.commit()

    analytics = Analytics(
        scan_id=scan.id, total_vulns=3,
        critical=1, high=1, medium=1, low=0, risk_score=8.5
    )
    db_session.add(analytics)
    db_session.commit()

    d = analytics.to_dict()
    for key in ("id", "scan_id", "total_vulns", "critical", "high", "medium", "low", "risk_score"):
        assert key in d


# ---------------------------------------------------------------------------
# TC-MD-06 / TC-MD-07  ScanConfig model
# ---------------------------------------------------------------------------

def test_scan_config_excluded_paths_parsed(db_session):
    """TC-MD-06: ScanConfig.to_dict parses CSV excluded_paths into a list."""
    cfg = ScanConfig(
        name="default",
        excluded_paths="logout, signout, delete",
        modules_enabled=json.dumps({"sql_injection": True}),
    )
    db_session.add(cfg)
    db_session.commit()

    d = cfg.to_dict()
    assert isinstance(d["excluded_paths"], list)
    assert "logout" in d["excluded_paths"]
    assert "signout" in d["excluded_paths"]


def test_scan_config_modules_enabled_parsed(db_session):
    """TC-MD-07: ScanConfig.to_dict parses modules_enabled JSON into a dict."""
    modules = {"sql_injection": True, "xss": False}
    cfg = ScanConfig(
        name="custom",
        modules_enabled=json.dumps(modules),
    )
    db_session.add(cfg)
    db_session.commit()

    d = cfg.to_dict()
    assert isinstance(d["modules_enabled"], dict)
    assert d["modules_enabled"]["sql_injection"] is True


# ---------------------------------------------------------------------------
# TC-MD-08  Analytics default risk_score
# ---------------------------------------------------------------------------

def test_analytics_default_risk_score(db_session):
    """TC-MD-08: Analytics.risk_score defaults to 0.0."""
    scan = Scan(target_url="http://example.com")
    db_session.add(scan)
    db_session.commit()

    analytics = Analytics(scan_id=scan.id)
    db_session.add(analytics)
    db_session.commit()

    assert analytics.risk_score == 0.0


# ---------------------------------------------------------------------------
# TC-MD-09 / TC-MD-10  Cascade delete
# ---------------------------------------------------------------------------

def test_scan_cascade_deletes_crawled_urls(db_session):
    """TC-MD-09: Deleting a Scan also deletes its associated CrawledUrl rows."""
    scan = Scan(target_url="http://example.com")
    db_session.add(scan)
    db_session.commit()

    cu = CrawledUrl(scan_id=scan.id, url="http://example.com/page",
                    depth=0, forms_count=0, status_code=200)
    db_session.add(cu)
    db_session.commit()
    cu_id = cu.id

    db_session.delete(scan)
    db_session.commit()

    assert db_session.query(CrawledUrl).get(cu_id) is None


def test_scan_cascade_deletes_vulnerabilities(db_session):
    """TC-MD-10: Deleting a Scan also deletes its associated Vulnerability rows."""
    scan = Scan(target_url="http://example.com")
    db_session.add(scan)
    db_session.commit()

    vuln = Vulnerability(
        scan_id=scan.id, vuln_type="XSS",
        url="http://example.com/", severity="High",
        evidence="...", remediation="...",
    )
    db_session.add(vuln)
    db_session.commit()
    vuln_id = vuln.id

    db_session.delete(scan)
    db_session.commit()

    assert db_session.query(Vulnerability).get(vuln_id) is None
