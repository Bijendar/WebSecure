"""
test_sql_injection.py – unit tests for app/scanner/sql_injection.py

Covers:
  TC-SQ-01  Error-based SQLi detected via error signature in response body
  TC-SQ-02  Error-based SQLi: clean response → no finding
  TC-SQ-03  Boolean-blind SQLi: response size delta triggers finding
  TC-SQ-04  Boolean-blind SQLi: similar sizes → no finding
  TC-SQ-05  Time-blind SQLi: elapsed ≥ sleep duration → finding
  TC-SQ-06  Time-blind SQLi: fast response → no finding
  TC-SQ-07  scan_url_for_sqli: query param path is executed
  TC-SQ-08  scan_url_for_sqli: form path is executed (GET form)
  TC-SQ-09  scan_url_for_sqli: form path is executed (POST form)
  TC-SQ-10  None response from make_request is handled without crash
"""
import time
import pytest
from unittest.mock import MagicMock, patch

from app.scanner.sql_injection import (
    scan_parameter_for_sqli,
    scan_url_for_sqli,
)


def _resp(text="", status_code=200):
    r = MagicMock()
    r.text = text
    r.status_code = status_code
    return r


# ---------------------------------------------------------------------------
# TC-SQ-01 / TC-SQ-02  Error-based detection
# ---------------------------------------------------------------------------

@patch("app.scanner.sql_injection.make_request")
def test_sqli_error_based_detected(mock_req):
    """TC-SQ-01: MySQL error string in body → Critical SQLi finding."""
    mock_req.return_value = _resp(
        "Warning: You have an error in your SQL syntax near ''"
    )
    session = MagicMock()
    findings = scan_parameter_for_sqli(
        session, "http://t.com/item", "GET",
        "id", {"id": "1"}, {}, timeout=5
    )
    assert len(findings) == 1
    assert findings[0]["vuln_type"] == "SQL Injection (Error-Based)"
    assert findings[0]["severity"] == "Critical"


@patch("app.scanner.sql_injection.make_request")
def test_sqli_error_based_clean(mock_req):
    """TC-SQ-02: Normal response → no SQLi finding."""
    mock_req.return_value = _resp("Welcome to our shop")
    session = MagicMock()
    findings = scan_parameter_for_sqli(
        session, "http://t.com/item", "GET",
        "id", {"id": "1"}, {}, timeout=5
    )
    assert findings == []


# ---------------------------------------------------------------------------
# TC-SQ-03 / TC-SQ-04  Boolean-blind detection
# ---------------------------------------------------------------------------

@patch("app.scanner.sql_injection.make_request")
def test_sqli_boolean_blind_detected(mock_req):
    """TC-SQ-03: TRUE response similar to baseline, FALSE very different → Boolean-blind finding."""
    baseline_body = "A" * 500
    true_body     = "A" * 510   # within 50 chars of baseline
    false_body    = "X" * 10    # >100 chars different

    # Call order: payload checks first (up to 5), then baseline, true, false
    # We stub all payload responses as clean, then return the blind trio
    clean = _resp("Normal response")
    mock_req.side_effect = (
        [clean] * 5               # error-based payload sweeps
        + [_resp(baseline_body)]  # baseline
        + [_resp(true_body)]      # true condition
        + [_resp(false_body)]     # false condition
    )
    session = MagicMock()
    findings = scan_parameter_for_sqli(
        session, "http://t.com/item", "GET",
        "id", {"id": "1"}, {}, timeout=5
    )
    assert any(f["vuln_type"] == "SQL Injection (Boolean-Blind)" for f in findings)


@patch("app.scanner.sql_injection.make_request")
def test_sqli_boolean_blind_no_delta(mock_req):
    """TC-SQ-04: All responses same size → no boolean-blind finding."""
    body = "A" * 500
    mock_req.return_value = _resp(body)
    session = MagicMock()
    findings = scan_parameter_for_sqli(
        session, "http://t.com/item", "GET",
        "id", {"id": "1"}, {}, timeout=5
    )
    assert not any(f["vuln_type"] == "SQL Injection (Boolean-Blind)" for f in findings)


# ---------------------------------------------------------------------------
# TC-SQ-05 / TC-SQ-06  Time-blind detection
# ---------------------------------------------------------------------------

@patch("time.time")
@patch("app.scanner.sql_injection.make_request")
def test_sqli_time_blind_detected(mock_req, mock_time):
    """TC-SQ-05: Elapsed time ≥ sleep duration → Time-Blind finding."""
    clean = _resp("Normal")
    # All error-based and boolean-blind calls return clean responses
    mock_req.return_value = clean

    # Simulate 5-second elapsed time for the sleep payload call
    mock_time.side_effect = [
        0.0,     # first call in boolean start
        0.1,     # boolean end
        0.2, 0.3, 0.4, 0.5, 0.6,  # misc
        10.0,    # sleep payload start
        15.0,    # sleep payload end → elapsed = 5 ≥ 4
    ]
    session = MagicMock()
    findings = scan_parameter_for_sqli(
        session, "http://t.com/item", "GET",
        "id", {"id": "1"}, {}, timeout=15
    )
    assert any(f["vuln_type"] == "SQL Injection (Time-Blind)" for f in findings)


@patch("app.scanner.sql_injection.make_request")
def test_sqli_none_response_no_crash(mock_req):
    """TC-SQ-10: None HTTP response is safely handled."""
    mock_req.return_value = None
    session = MagicMock()
    findings = scan_parameter_for_sqli(
        session, "http://t.com/item", "GET",
        "id", {"id": "1"}, {}, timeout=5
    )
    assert isinstance(findings, list)


# ---------------------------------------------------------------------------
# TC-SQ-07 – TC-SQ-09  scan_url_for_sqli entry-point routing
# ---------------------------------------------------------------------------

@patch("app.scanner.sql_injection.scan_parameter_for_sqli", return_value=[{"vuln": "sqli"}])
def test_scan_url_sqli_query_param(mock_inner):
    """TC-SQ-07: URL with query params calls scan_parameter_for_sqli."""
    session = MagicMock()
    results = scan_url_for_sqli(session, "http://t.com/item?id=1", [], timeout=5)
    mock_inner.assert_called()
    assert results == [{"vuln": "sqli"}]


@patch("app.scanner.sql_injection.scan_parameter_for_sqli", return_value=[])
def test_scan_url_sqli_get_form(mock_inner):
    """TC-SQ-08: GET form inputs are routed to scan_parameter_for_sqli."""
    session = MagicMock()
    forms = [{"form_action": "http://t.com/search", "method": "GET",
              "inputs": [{"name": "q", "type": "text", "value": ""}]}]
    scan_url_for_sqli(session, "http://t.com/search", forms, timeout=5)
    mock_inner.assert_called()


@patch("app.scanner.sql_injection.scan_parameter_for_sqli", return_value=[])
def test_scan_url_sqli_post_form(mock_inner):
    """TC-SQ-09: POST form inputs are routed to scan_parameter_for_sqli."""
    session = MagicMock()
    forms = [{"form_action": "http://t.com/login", "method": "POST",
              "inputs": [{"name": "username", "type": "text", "value": ""}]}]
    scan_url_for_sqli(session, "http://t.com/login", forms, timeout=5)
    mock_inner.assert_called()
