"""
test_sensitive_data.py – unit tests for app/scanner/sensitive_data.py

Covers:
  TC-SD-01  AWS Access Key ID regex detected in response body
  TC-SD-02  Google API Key regex detected
  TC-SD-03  SSN pattern detected
  TC-SD-04  No sensitive pattern → empty list
  TC-SD-05  Redacted match in evidence (full key NOT logged)
  TC-SD-06  Command Injection via '; id' → Critical finding
  TC-SD-07  Command Injection: clean response → no finding
  TC-SD-08  None response handled without crash
  TC-SD-09  scan_url_for_sensitive_and_cmd: query-param path executed
  TC-SD-10  scan_url_for_sensitive_and_cmd: POST form path executed
"""
import pytest
from unittest.mock import MagicMock, patch

from app.scanner.sensitive_data import (
    scan_response_for_sensitive_data,
    scan_parameter_for_command_injection,
    scan_url_for_sensitive_and_cmd,
)


URL = "http://target.com/"


# ---------------------------------------------------------------------------
# TC-SD-01  AWS Key detected
# ---------------------------------------------------------------------------

def test_aws_key_detected():
    """TC-SD-01: AWS Access Key ID pattern in response → High finding."""
    body = "Config: aws_access_key_id=AKIAIOSFODNN7EXAMPLE"
    findings = scan_response_for_sensitive_data(URL, body)
    types = [f["vuln_type"] for f in findings]
    assert any("Amazon AWS Access Key ID" in t for t in types)
    aws_f = next(f for f in findings if "Amazon AWS" in f["vuln_type"])
    assert aws_f["severity"] == "High"


# ---------------------------------------------------------------------------
# TC-SD-02  Google API Key detected
# ---------------------------------------------------------------------------

def test_google_api_key_detected():
    """TC-SD-02: Google API Key pattern in response → High finding."""
    body = "key = AIzaSyAbcDefGhIjKlMnOpQrStUvWxYz12345678"
    findings = scan_response_for_sensitive_data(URL, body)
    assert any("Google API Key" in f["vuln_type"] for f in findings)


# ---------------------------------------------------------------------------
# TC-SD-03  SSN detected
# ---------------------------------------------------------------------------

def test_ssn_detected():
    """TC-SD-03: Social Security Number pattern → Medium finding."""
    body = "User SSN: 123-45-6789"
    findings = scan_response_for_sensitive_data(URL, body)
    assert any("Social Security Number" in f["vuln_type"] for f in findings)
    ssn_f = next(f for f in findings if "Social Security Number" in f["vuln_type"])
    assert ssn_f["severity"] == "Medium"


# ---------------------------------------------------------------------------
# TC-SD-04  No sensitive data
# ---------------------------------------------------------------------------

def test_no_sensitive_data_clean():
    """TC-SD-04: Normal page body → empty findings."""
    body = "<html><body><p>Welcome to our shop</p></body></html>"
    findings = scan_response_for_sensitive_data(URL, body)
    assert findings == []


# ---------------------------------------------------------------------------
# TC-SD-05  Evidence is redacted (no full secret logged)
# ---------------------------------------------------------------------------

def test_sensitive_data_evidence_redacted():
    """TC-SD-05: Evidence field should NOT contain the full AWS key value."""
    full_key = "AKIAIOSFODNN7EXAMPLE"
    body = f"key={full_key}"
    findings = scan_response_for_sensitive_data(URL, body)
    for f in findings:
        if "Amazon AWS" in f["vuln_type"]:
            assert full_key not in f["evidence"], "Full secret key must not appear in evidence"


# ---------------------------------------------------------------------------
# TC-SD-06  Command Injection detected
# ---------------------------------------------------------------------------

@patch("app.scanner.sensitive_data.make_request")
def test_command_injection_detected(mock_req):
    """TC-SD-06: OS shell signature in response → Critical Command Injection finding."""
    resp = MagicMock()
    resp.text = "uid=1000(websecure) gid=1000(websecure)"
    mock_req.return_value = resp
    session = MagicMock()

    findings = scan_parameter_for_command_injection(
        session, "http://t.com/ping", "POST",
        "ip", {}, {"ip": "127.0.0.1"}, timeout=5
    )
    assert len(findings) == 1
    assert findings[0]["vuln_type"] == "OS Command Injection"
    assert findings[0]["severity"] == "Critical"


# ---------------------------------------------------------------------------
# TC-SD-07  Clean response → no command injection finding
# ---------------------------------------------------------------------------

@patch("app.scanner.sensitive_data.make_request")
def test_command_injection_clean(mock_req):
    """TC-SD-07: Response without shell output → no finding."""
    resp = MagicMock()
    resp.text = "Pinging 127.0.0.1... success"
    mock_req.return_value = resp
    session = MagicMock()

    findings = scan_parameter_for_command_injection(
        session, "http://t.com/ping", "POST",
        "ip", {}, {"ip": "127.0.0.1"}, timeout=5
    )
    assert findings == []


# ---------------------------------------------------------------------------
# TC-SD-08  None response handled
# ---------------------------------------------------------------------------

@patch("app.scanner.sensitive_data.make_request")
def test_command_injection_none_response(mock_req):
    """TC-SD-08: None HTTP response does not raise an exception."""
    mock_req.return_value = None
    session = MagicMock()

    findings = scan_parameter_for_command_injection(
        session, "http://t.com/ping", "POST",
        "ip", {}, {"ip": "127.0.0.1"}, timeout=5
    )
    assert isinstance(findings, list)


# ---------------------------------------------------------------------------
# TC-SD-09  scan_url_for_sensitive_and_cmd query-param path
# ---------------------------------------------------------------------------

@patch("app.scanner.sensitive_data.scan_parameter_for_command_injection", return_value=[])
@patch("app.scanner.sensitive_data.scan_response_for_sensitive_data", return_value=[])
def test_scan_url_query_param_path(mock_sens, mock_cmd):
    """TC-SD-09: URL with query param triggers command-injection scan on that param."""
    session = MagicMock()
    scan_url_for_sensitive_and_cmd(
        session, "http://t.com/run?cmd=ls", "", [], timeout=5
    )
    mock_cmd.assert_called()


# ---------------------------------------------------------------------------
# TC-SD-10  scan_url_for_sensitive_and_cmd POST form path
# ---------------------------------------------------------------------------

@patch("app.scanner.sensitive_data.scan_parameter_for_command_injection", return_value=[])
@patch("app.scanner.sensitive_data.scan_response_for_sensitive_data", return_value=[])
def test_scan_url_post_form_path(mock_sens, mock_cmd):
    """TC-SD-10: POST form inputs are routed to command-injection scanner."""
    session = MagicMock()
    forms = [{"form_action": "http://t.com/exec", "method": "POST",
              "inputs": [{"name": "cmd", "type": "text", "value": ""}]}]
    scan_url_for_sensitive_and_cmd(session, "http://t.com/exec", "", forms, timeout=5)
    mock_cmd.assert_called()
