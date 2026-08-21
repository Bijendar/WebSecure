"""
test_xss.py – unit tests for app/scanner/xss.py

Covers:
  TC-XS-01  Reflected XSS: payload echoed verbatim → High finding
  TC-XS-02  Reflected XSS: payload HTML-encoded in response → no finding
  TC-XS-03  None response handled without crash
  TC-XS-04  All six built-in payloads are tried before giving up
  TC-XS-05  scan_url_for_xss: GET query param path executed
  TC-XS-06  scan_url_for_xss: POST form path executed
  TC-XS-07  Finding returned contains correct vuln_type and severity
  TC-XS-08  scan_url_for_xss: URL without params skips query-param branch
"""
import pytest
from unittest.mock import MagicMock, patch, call

from app.scanner.xss import scan_parameter_for_xss, scan_url_for_xss, XSS_PAYLOADS


def _resp(text="", status_code=200):
    r = MagicMock()
    r.text = text
    r.status_code = status_code
    return r


# ---------------------------------------------------------------------------
# TC-XS-01  Reflected payload detected
# ---------------------------------------------------------------------------

@patch("app.scanner.xss.make_request")
def test_xss_reflected_detected(mock_req):
    """TC-XS-01: Response contains unescaped payload → High XSS finding."""
    payload = XSS_PAYLOADS[0]  # "<script>alert(1)</script>"
    mock_req.return_value = _resp(f"<p>Search: {payload}</p>")
    session = MagicMock()

    findings = scan_parameter_for_xss(
        session, "http://t.com/search", "GET",
        "q", {"q": ""}, {}, timeout=5
    )
    assert len(findings) == 1
    assert findings[0]["vuln_type"] == "Cross-Site Scripting (Reflected XSS)"
    assert findings[0]["severity"] == "High"


# ---------------------------------------------------------------------------
# TC-XS-02  HTML-encoded payload → no finding
# ---------------------------------------------------------------------------

@patch("app.scanner.xss.make_request")
def test_xss_encoded_no_finding(mock_req):
    """TC-XS-02: HTML-escaped payload in response → no finding."""
    mock_req.return_value = _resp(
        "<p>Search: &lt;script&gt;alert(1)&lt;/script&gt;</p>"
    )
    session = MagicMock()

    findings = scan_parameter_for_xss(
        session, "http://t.com/search", "GET",
        "q", {"q": ""}, {}, timeout=5
    )
    assert findings == []


# ---------------------------------------------------------------------------
# TC-XS-03  None response handled
# ---------------------------------------------------------------------------

@patch("app.scanner.xss.make_request")
def test_xss_none_response_no_crash(mock_req):
    """TC-XS-03: None response is gracefully skipped."""
    mock_req.return_value = None
    session = MagicMock()

    findings = scan_parameter_for_xss(
        session, "http://t.com/search", "GET",
        "q", {"q": ""}, {}, timeout=5
    )
    assert isinstance(findings, list)


# ---------------------------------------------------------------------------
# TC-XS-04  All payloads are attempted when no match found
# ---------------------------------------------------------------------------

@patch("app.scanner.xss.make_request")
def test_xss_all_payloads_tried(mock_req):
    """TC-XS-04: All XSS_PAYLOADS are tried before returning empty list."""
    mock_req.return_value = _resp("safe response")
    session = MagicMock()

    scan_parameter_for_xss(
        session, "http://t.com/search", "GET",
        "q", {"q": ""}, {}, timeout=5
    )
    assert mock_req.call_count == len(XSS_PAYLOADS)


# ---------------------------------------------------------------------------
# TC-XS-05 / TC-XS-06  scan_url_for_xss routing
# ---------------------------------------------------------------------------

@patch("app.scanner.xss.scan_parameter_for_xss", return_value=[{"vuln": "xss"}])
def test_scan_url_xss_query_param(mock_inner):
    """TC-XS-05: URL with query param routes to scan_parameter_for_xss."""
    session = MagicMock()
    results = scan_url_for_xss(session, "http://t.com/search?q=hello", [], timeout=5)
    mock_inner.assert_called()
    assert results == [{"vuln": "xss"}]


@patch("app.scanner.xss.scan_parameter_for_xss", return_value=[])
def test_scan_url_xss_post_form(mock_inner):
    """TC-XS-06: POST form inputs are routed to scan_parameter_for_xss."""
    session = MagicMock()
    forms = [{"form_action": "http://t.com/login", "method": "POST",
              "inputs": [{"name": "email", "type": "email", "value": ""}]}]
    scan_url_for_xss(session, "http://t.com/login", forms, timeout=5)
    mock_inner.assert_called()


# ---------------------------------------------------------------------------
# TC-XS-07  Finding structure validation
# ---------------------------------------------------------------------------

@patch("app.scanner.xss.make_request")
def test_xss_finding_has_correct_fields(mock_req):
    """TC-XS-07: Finding dict contains all required keys."""
    payload = XSS_PAYLOADS[0]
    mock_req.return_value = _resp(f"Result: {payload}")
    session = MagicMock()

    findings = scan_parameter_for_xss(
        session, "http://t.com/page", "GET",
        "input", {"input": ""}, {}, timeout=5
    )
    assert len(findings) == 1
    f = findings[0]
    for key in ("vuln_type", "url", "parameter", "severity", "evidence", "remediation"):
        assert key in f, f"Missing key: {key}"


# ---------------------------------------------------------------------------
# TC-XS-08  URL without query params skips query-param branch
# ---------------------------------------------------------------------------

@patch("app.scanner.xss.scan_parameter_for_xss", return_value=[])
def test_scan_url_xss_no_params_no_call(mock_inner):
    """TC-XS-08: URL with no query params does not trigger scan_parameter_for_xss."""
    session = MagicMock()
    scan_url_for_xss(session, "http://t.com/home", [], timeout=5)
    mock_inner.assert_not_called()
