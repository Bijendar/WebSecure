"""
test_routes.py – integration tests for app/routes.py (REST API layer)

Covers:
  TC-RT-01  GET /  → 200 HTML response
  TC-RT-02  GET /api/scans → 200 JSON list (empty)
  TC-RT-03  POST /api/scan/start → 200, returns scan_id
  TC-RT-04  POST /api/scan/start with missing target_url → 400
  TC-RT-05  POST /api/scan/start with invalid URL → 400
  TC-RT-06  GET /api/scan/status/<id> for existing scan → 200
  TC-RT-07  GET /api/scan/status/<id> for nonexistent → 404
  TC-RT-08  GET /api/scan/results/<id> → 200, returns vulnerabilities + crawled_urls keys
  TC-RT-09  GET /api/analytics → 200, returns expected top-level keys
  TC-RT-10  GET /api/scan/<id>/report/json → triggers report generator
"""
import json
import pytest
from unittest.mock import patch, MagicMock


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def post_json(client, url, data):
    return client.post(url, data=json.dumps(data), content_type="application/json")


# ---------------------------------------------------------------------------
# TC-RT-01  Dashboard renders
# ---------------------------------------------------------------------------

def test_index_returns_html(flask_client):
    """TC-RT-01: GET / returns 200 with HTML body."""
    resp = flask_client.get("/")
    assert resp.status_code == 200
    assert b"WEBSECURE" in resp.data or b"websecure" in resp.data.lower()


# ---------------------------------------------------------------------------
# TC-RT-02  Empty scan list
# ---------------------------------------------------------------------------

def test_get_scans_empty(flask_client):
    """TC-RT-02: GET /api/scans returns 200 and an empty JSON list initially."""
    resp = flask_client.get("/api/scans")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, list)


# ---------------------------------------------------------------------------
# TC-RT-03  Start scan
# ---------------------------------------------------------------------------

@patch("app.routes.threading.Thread")
def test_start_scan_success(mock_thread, flask_client):
    """TC-RT-03: POST /api/scan/start with valid URL returns scan_id."""
    mock_thread.return_value = MagicMock()
    resp = post_json(flask_client, "/api/scan/start", {"target_url": "http://example.com"})
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert "scan_id" in data
    assert data["status"] == "pending"


# ---------------------------------------------------------------------------
# TC-RT-04  Missing target_url → 400
# ---------------------------------------------------------------------------

def test_start_scan_missing_url(flask_client):
    """TC-RT-04: POST /api/scan/start without target_url → 400 error."""
    resp = post_json(flask_client, "/api/scan/start", {})
    assert resp.status_code == 400
    data = json.loads(resp.data)
    assert "error" in data


# ---------------------------------------------------------------------------
# TC-RT-05  Invalid URL scheme → 400
# ---------------------------------------------------------------------------

def test_start_scan_invalid_url(flask_client):
    """TC-RT-05: POST /api/scan/start with ftp:// scheme → 400 error."""
    resp = post_json(flask_client, "/api/scan/start", {"target_url": "ftp://example.com"})
    assert resp.status_code == 400


# ---------------------------------------------------------------------------
# TC-RT-06 / TC-RT-07  Scan status
# ---------------------------------------------------------------------------

@patch("app.routes.threading.Thread")
def test_scan_status_existing(mock_thread, flask_client):
    """TC-RT-06: GET /api/scan/status/<id> for a valid scan → 200 with status field."""
    mock_thread.return_value = MagicMock()
    # Create a scan first
    start = post_json(flask_client, "/api/scan/start", {"target_url": "http://example.com"})
    scan_id = json.loads(start.data)["scan_id"]

    resp = flask_client.get(f"/api/scan/status/{scan_id}")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert "status" in data
    assert "target_url" in data


def test_scan_status_nonexistent(flask_client):
    """TC-RT-07: GET /api/scan/status/99999 for unknown id → 404."""
    resp = flask_client.get("/api/scan/status/99999")
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# TC-RT-08  Scan results structure
# ---------------------------------------------------------------------------

@patch("app.routes.threading.Thread")
def test_scan_results_keys(mock_thread, flask_client):
    """TC-RT-08: GET /api/scan/results/<id> returns 'vulnerabilities' and 'crawled_urls' keys."""
    mock_thread.return_value = MagicMock()
    start = post_json(flask_client, "/api/scan/start", {"target_url": "http://example.com"})
    scan_id = json.loads(start.data)["scan_id"]

    resp = flask_client.get(f"/api/scan/results/{scan_id}")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert "vulnerabilities" in data
    assert "crawled_urls" in data


# ---------------------------------------------------------------------------
# TC-RT-09  Analytics endpoint structure
# ---------------------------------------------------------------------------

def test_analytics_keys(flask_client):
    """TC-RT-09: GET /api/analytics returns expected top-level keys."""
    resp = flask_client.get("/api/analytics")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    for key in ("total_scans", "severity_distribution", "vuln_types_frequency", "scan_history"):
        assert key in data, f"Missing key: {key}"


# ---------------------------------------------------------------------------
# TC-RT-10  Report generation endpoint
# ---------------------------------------------------------------------------

@patch("app.routes.generate_report", return_value=(None, None, None))
@patch("app.routes.threading.Thread")
def test_report_download_json(mock_thread, mock_gen, flask_client):
    """TC-RT-10: GET /api/scan/<id>/report/json calls generate_report."""
    mock_thread.return_value = MagicMock()
    start = post_json(flask_client, "/api/scan/start", {"target_url": "http://example.com"})
    scan_id = json.loads(start.data)["scan_id"]

    flask_client.get(f"/api/scan/{scan_id}/report/json")
    mock_gen.assert_called_once_with(scan_id, "json")
