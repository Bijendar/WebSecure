"""
test_engine.py – unit tests for app/scanner/engine.py

Covers:
  TC-EN-01  calculate_risk_score: all zeros → 0.0
  TC-EN-02  calculate_risk_score: capped at 10.0
  TC-EN-03  calculate_risk_score: weighted formula correct
  TC-EN-04  scan_worker: nonexistent scan_id exits cleanly
  TC-EN-05  scan_worker: marks scan as 'running' then 'completed'
  TC-EN-06  scan_worker: deduplicates identical vuln (type, url, param) keys
  TC-EN-07  scan_worker: creates Analytics row on completion
  TC-EN-08  scan_worker: marks scan 'failed' when crawler raises exception
"""
import json
import pytest
from unittest.mock import patch, MagicMock
from datetime import datetime

from app.scanner.engine import calculate_risk_score


# ---------------------------------------------------------------------------
# TC-EN-01 – TC-EN-03  Pure function: calculate_risk_score
# ---------------------------------------------------------------------------

def test_risk_score_all_zeros():
    """TC-EN-01: No vulnerabilities → risk score 0.0."""
    assert calculate_risk_score(0, 0, 0, 0) == 0.0


def test_risk_score_capped():
    """TC-EN-02: Score exceeding 10.0 is capped at 10.0."""
    assert calculate_risk_score(100, 100, 100, 100) == 10.0


def test_risk_score_formula():
    """TC-EN-03: Weights applied: Critical×5.0 + High×3.5 + Medium×2.0 + Low×0.5."""
    score = calculate_risk_score(1, 0, 0, 0)   # 1 critical = 5.0
    assert score == pytest.approx(5.0)

    score2 = calculate_risk_score(0, 1, 0, 0)  # 1 high = 3.5
    assert score2 == pytest.approx(3.5)

    score3 = calculate_risk_score(0, 0, 1, 0)  # 1 medium = 2.0
    assert score3 == pytest.approx(2.0)

    score4 = calculate_risk_score(0, 0, 0, 1)  # 1 low = 0.5
    assert score4 == pytest.approx(0.5)


# ---------------------------------------------------------------------------
# Helpers for scan_worker tests
# ---------------------------------------------------------------------------

def _make_scan(scan_id=1, target_url="http://t.com", status="pending"):
    scan = MagicMock()
    scan.id = scan_id
    scan.target_url = target_url
    scan.status = status
    return scan


def _base_config():
    return {
        "max_depth": 1,
        "timeout": 5,
        "excluded_paths": [],
        "modules_enabled": {
            "sql_injection": False,
            "xss": False,
            "csrf": False,
            "headers": False,
            "sensitive_data": False,
        },
    }


# ---------------------------------------------------------------------------
# TC-EN-04  Nonexistent scan_id
# ---------------------------------------------------------------------------

@patch("app.scanner.engine.get_db_session")
def test_scan_worker_nonexistent_scan(mock_get_db):
    """TC-EN-04: scan_worker with unknown scan_id logs error and returns cleanly."""
    from app.scanner.engine import scan_worker

    mock_db = MagicMock()
    mock_db.query.return_value.get.return_value = None  # scan not found
    mock_get_db.return_value = mock_db

    # Should not raise
    scan_worker(999, "http://t.com", _base_config())

    mock_db.close.assert_called_once()


# ---------------------------------------------------------------------------
# TC-EN-05  Status lifecycle
# ---------------------------------------------------------------------------

@patch("app.scanner.engine.crawl_site", return_value=({}, []))
@patch("app.scanner.engine.get_scanner_session")
@patch("app.scanner.engine.get_db_session")
def test_scan_worker_status_lifecycle(mock_get_db, mock_sess, mock_crawl):
    """TC-EN-05: scan_worker transitions status to 'running' then 'completed'."""
    from app.scanner.engine import scan_worker
    from types import SimpleNamespace

    # Use SimpleNamespace so plain attribute assignment works and we can track it
    statuses = []

    class TrackingScan:
        id = 1
        target_url = "http://t.com"
        _status = "pending"
        config_json = "{}"
        end_time = None

        @property
        def status(self):
            return self._status

        @status.setter
        def status(self, val):
            statuses.append(val)
            self._status = val

    scan = TrackingScan()
    mock_db = MagicMock()
    mock_db.query.return_value.get.return_value = scan
    mock_get_db.return_value = mock_db

    scan_worker(1, "http://t.com", _base_config())

    assert "running" in statuses
    assert "completed" in statuses


# ---------------------------------------------------------------------------
# TC-EN-06  Deduplication of identical findings
# ---------------------------------------------------------------------------

@patch("app.scanner.engine.crawl_site")
@patch("app.scanner.engine.get_scanner_session")
@patch("app.scanner.engine.get_db_session")
@patch("app.scanner.engine.make_request")
def test_scan_worker_deduplicates_findings(mock_req, mock_get_db, mock_sess, mock_crawl):
    """TC-EN-06: Duplicate (type, url, param) findings are stored only once."""
    from app.scanner.engine import scan_worker
    from app.scanner import headers as hdr_module
    from app.scanner import csrf as csrf_module

    # One crawled URL, one response
    resp = MagicMock()
    resp.headers = {}
    resp.text = ""
    mock_req.return_value = resp

    crawled = {"http://t.com/": {"depth": 0, "status_code": 200, "forms_count": 0}}
    mock_crawl.return_value = (crawled, [])

    dup_finding = {
        "vuln_type": "Missing Security Header: X-Frame-Options",
        "url": "http://t.com/",
        "parameter": "X-Frame-Options",
        "severity": "Low",
        "evidence": "...",
        "remediation": "...",
    }

    # Return two identical findings from headers module
    with patch("app.scanner.engine.scan_security_headers", return_value=[dup_finding, dup_finding]):
        scan = _make_scan()
        scan._status = "pending"
        type(scan).status = property(lambda s: s._status, lambda s, v: setattr(s, "_status", v))

        added_vulns = []
        mock_db = MagicMock()
        mock_db.query.return_value.get.return_value = scan
        mock_db.add.side_effect = lambda obj: added_vulns.append(obj)
        mock_get_db.return_value = mock_db

        cfg = {**_base_config(), "modules_enabled": {
            "sql_injection": False, "xss": False, "csrf": False,
            "headers": True, "sensitive_data": False
        }}
        scan_worker(1, "http://t.com", cfg)

    from app.models import Vulnerability
    vuln_count = sum(1 for obj in added_vulns if isinstance(obj, Vulnerability))
    assert vuln_count == 1, f"Expected 1 deduped vuln, got {vuln_count}"


# ---------------------------------------------------------------------------
# TC-EN-07  Analytics row created
# ---------------------------------------------------------------------------

@patch("app.scanner.engine.crawl_site", return_value=({}, []))
@patch("app.scanner.engine.get_scanner_session")
@patch("app.scanner.engine.get_db_session")
def test_scan_worker_creates_analytics(mock_get_db, mock_sess, mock_crawl):
    """TC-EN-07: Analytics object is added to db on scan completion."""
    from app.scanner.engine import scan_worker
    from app.models import Analytics

    scan = _make_scan()
    scan._status = "pending"
    type(scan).status = property(lambda s: s._status, lambda s, v: setattr(s, "_status", v))

    added = []
    mock_db = MagicMock()
    mock_db.query.return_value.get.return_value = scan
    mock_db.add.side_effect = lambda obj: added.append(obj)
    mock_get_db.return_value = mock_db

    scan_worker(1, "http://t.com", _base_config())

    analytics_added = [obj for obj in added if isinstance(obj, Analytics)]
    assert len(analytics_added) == 1


# ---------------------------------------------------------------------------
# TC-EN-08  Exception marks scan as 'failed'
# ---------------------------------------------------------------------------

@patch("app.scanner.engine.crawl_site", side_effect=RuntimeError("Network error"))
@patch("app.scanner.engine.get_scanner_session")
@patch("app.scanner.engine.get_db_session")
def test_scan_worker_marks_failed_on_exception(mock_get_db, mock_sess, mock_crawl):
    """TC-EN-08: Unhandled exception during crawl marks scan status as 'failed'."""
    from app.scanner.engine import scan_worker

    statuses = []
    scan = _make_scan()
    scan._status = "pending"
    type(scan).status = property(
        lambda s: s._status,
        lambda s, v: (statuses.append(v), setattr(s, "_status", v))
    )

    mock_db = MagicMock()
    mock_db.query.return_value.get.return_value = scan
    mock_get_db.return_value = mock_db

    scan_worker(1, "http://t.com", _base_config())

    assert "failed" in statuses
