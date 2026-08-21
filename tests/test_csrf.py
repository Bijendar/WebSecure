"""
test_csrf.py – unit tests for app/scanner/csrf.py

Covers:
  TC-CS-01  POST form with no CSRF token → High finding
  TC-CS-02  POST form with valid token → no finding
  TC-CS-03  POST form with empty token value → Medium (weak token) finding
  TC-CS-04  POST form with short token value → Medium (weak token) finding
  TC-CS-05  GET form ignored (CSRF only targets state-changing methods)
  TC-CS-06  Set-Cookie header missing SameSite → Medium finding
  TC-CS-07  Set-Cookie header with SameSite=Lax → no cookie finding
  TC-CS-08  No response headers provided → cookie check skipped safely
  TC-CS-09  Multiple forms → each is evaluated independently
"""
import pytest
from app.scanner.csrf import scan_for_csrf


def _form(method="POST", action="http://t.com/submit", inputs=None):
    """Helper to build a form dict."""
    return {
        "form_action": action,
        "method": method,
        "inputs": inputs or [],
    }


def _inp(name, value="", inp_type="text"):
    return {"name": name, "type": inp_type, "value": value}


SESSION = None  # csrf module does not use the session object


# ---------------------------------------------------------------------------
# TC-CS-01  Missing token → High finding
# ---------------------------------------------------------------------------

def test_csrf_missing_token_detected():
    """TC-CS-01: POST form with no CSRF token field → High severity finding."""
    form = _form(inputs=[_inp("username"), _inp("password")])
    findings = scan_for_csrf(SESSION, "http://t.com/login", [form])
    assert len(findings) >= 1
    vuln_types = [f["vuln_type"] for f in findings]
    assert "Cross-Site Request Forgery (CSRF)" in vuln_types
    csrf_f = next(f for f in findings if f["vuln_type"] == "Cross-Site Request Forgery (CSRF)")
    assert csrf_f["severity"] == "High"


# ---------------------------------------------------------------------------
# TC-CS-02  Valid token → no CSRF finding
# ---------------------------------------------------------------------------

def test_csrf_valid_token_no_finding():
    """TC-CS-02: POST form with a valid-length CSRF token → no CSRF finding."""
    form = _form(inputs=[
        _inp("username"),
        _inp("csrf_token", value="a1b2c3d4e5f6g7h8"),  # 16 chars, not a placeholder
    ])
    findings = scan_for_csrf(SESSION, "http://t.com/login", [form])
    csrf_findings = [f for f in findings if f["vuln_type"] == "Cross-Site Request Forgery (CSRF)"]
    assert len(csrf_findings) == 0


# ---------------------------------------------------------------------------
# TC-CS-03  Empty token value → Medium (weak)
# ---------------------------------------------------------------------------

def test_csrf_empty_token_weak():
    """TC-CS-03: CSRF token field present but empty value → Medium finding."""
    form = _form(inputs=[_inp("csrf_token", value="")])
    findings = scan_for_csrf(SESSION, "http://t.com/login", [form])
    weak = [f for f in findings if "Weak" in f["vuln_type"]]
    assert len(weak) == 1
    assert weak[0]["severity"] == "Medium"


# ---------------------------------------------------------------------------
# TC-CS-04  Short token → Medium (weak)
# ---------------------------------------------------------------------------

def test_csrf_short_token_weak():
    """TC-CS-04: CSRF token value too short (<8 chars) → Medium finding."""
    form = _form(inputs=[_inp("csrf_token", value="abc")])
    findings = scan_for_csrf(SESSION, "http://t.com/login", [form])
    weak = [f for f in findings if "Weak" in f["vuln_type"]]
    assert len(weak) == 1


# ---------------------------------------------------------------------------
# TC-CS-05  GET form is ignored
# ---------------------------------------------------------------------------

def test_csrf_get_form_ignored():
    """TC-CS-05: GET forms should not be flagged for CSRF."""
    form = _form(method="GET", inputs=[_inp("search")])
    findings = scan_for_csrf(SESSION, "http://t.com/", [form])
    csrf_f = [f for f in findings if f["vuln_type"] == "Cross-Site Request Forgery (CSRF)"]
    assert len(csrf_f) == 0


# ---------------------------------------------------------------------------
# TC-CS-06  Missing SameSite cookie attribute
# ---------------------------------------------------------------------------

def test_csrf_cookie_missing_samesite():
    """TC-CS-06: Set-Cookie header without SameSite → Medium finding."""
    headers = {"Set-Cookie": "session_id=abc123; HttpOnly; Path=/"}
    findings = scan_for_csrf(SESSION, "http://t.com/", [], response_headers=headers)
    cookie_f = [f for f in findings if "SameSite" in f["vuln_type"]]
    assert len(cookie_f) == 1
    assert cookie_f[0]["severity"] == "Medium"


# ---------------------------------------------------------------------------
# TC-CS-07  SameSite present → no cookie finding
# ---------------------------------------------------------------------------

def test_csrf_cookie_has_samesite_no_finding():
    """TC-CS-07: Cookie with SameSite=Lax should not generate a finding."""
    headers = {"Set-Cookie": "session_id=abc123; HttpOnly; SameSite=Lax; Path=/"}
    findings = scan_for_csrf(SESSION, "http://t.com/", [], response_headers=headers)
    cookie_f = [f for f in findings if "SameSite" in f["vuln_type"]]
    assert len(cookie_f) == 0


# ---------------------------------------------------------------------------
# TC-CS-08  No headers provided → safe
# ---------------------------------------------------------------------------

def test_csrf_no_headers_no_crash():
    """TC-CS-08: Passing None as response_headers does not raise an error."""
    findings = scan_for_csrf(SESSION, "http://t.com/", [], response_headers=None)
    assert isinstance(findings, list)


# ---------------------------------------------------------------------------
# TC-CS-09  Multiple forms
# ---------------------------------------------------------------------------

def test_csrf_multiple_forms_evaluated_independently():
    """TC-CS-09: Two forms – one safe, one vulnerable – returns exactly one finding."""
    safe_form = _form(inputs=[_inp("csrf_token", value="securetoken12345")])
    vuln_form = _form(action="http://t.com/transfer", inputs=[_inp("amount")])
    findings = scan_for_csrf(SESSION, "http://t.com/", [safe_form, vuln_form])
    csrf_findings = [f for f in findings if f["vuln_type"] == "Cross-Site Request Forgery (CSRF)"]
    assert len(csrf_findings) == 1
