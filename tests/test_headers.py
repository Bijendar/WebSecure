"""
test_headers.py – unit tests for app/scanner/headers.py

Covers:
  TC-HD-01  All five recommended headers missing → five findings
  TC-HD-02  All five headers present with no weaknesses → no findings
  TC-HD-03  CSP with 'unsafe-inline' → Low weakness finding
  TC-HD-04  CSP with 'unsafe-eval' → Low weakness finding
  TC-HD-05  CSP with wildcard default-src → Low weakness finding
  TC-HD-06  HSTS with max-age < 15768000 → Low finding
  TC-HD-07  HSTS with max-age ≥ 15768000 → no HSTS finding
  TC-HD-08  Findings contain all required dict keys
  TC-HD-09  Header name comparison is case-insensitive
"""
import pytest
from app.scanner.headers import scan_security_headers


URL = "http://example.com/"

GOOD_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer-when-downgrade",
}


# ---------------------------------------------------------------------------
# TC-HD-01  All missing
# ---------------------------------------------------------------------------

def test_all_headers_missing():
    """TC-HD-01: Empty header dict → five Missing-header findings."""
    findings = scan_security_headers(URL, {})
    missing = [f for f in findings if f["vuln_type"].startswith("Missing Security Header")]
    assert len(missing) == 5


# ---------------------------------------------------------------------------
# TC-HD-02  All present and clean
# ---------------------------------------------------------------------------

def test_all_headers_present_clean():
    """TC-HD-02: All recommended headers present with safe values → no findings."""
    findings = scan_security_headers(URL, GOOD_HEADERS)
    assert findings == []


# ---------------------------------------------------------------------------
# TC-HD-03  CSP unsafe-inline
# ---------------------------------------------------------------------------

def test_csp_unsafe_inline_flagged():
    """TC-HD-03: CSP containing 'unsafe-inline' → Low weakness finding."""
    headers = {**GOOD_HEADERS, "Content-Security-Policy": "default-src 'self' 'unsafe-inline'"}
    findings = scan_security_headers(URL, headers)
    weak = [f for f in findings if "Weak Content-Security-Policy" in f["vuln_type"]]
    assert len(weak) == 1
    assert weak[0]["severity"] == "Low"


# ---------------------------------------------------------------------------
# TC-HD-04  CSP unsafe-eval
# ---------------------------------------------------------------------------

def test_csp_unsafe_eval_flagged():
    """TC-HD-04: CSP containing 'unsafe-eval' → weakness finding."""
    headers = {**GOOD_HEADERS, "Content-Security-Policy": "script-src 'unsafe-eval'"}
    findings = scan_security_headers(URL, headers)
    assert any("Weak Content-Security-Policy" in f["vuln_type"] for f in findings)


# ---------------------------------------------------------------------------
# TC-HD-05  CSP wildcard
# ---------------------------------------------------------------------------

def test_csp_wildcard_flagged():
    """TC-HD-05: CSP wildcard default-src → weakness finding."""
    headers = {**GOOD_HEADERS, "Content-Security-Policy": "default-src *"}
    findings = scan_security_headers(URL, headers)
    assert any("Weak Content-Security-Policy" in f["vuln_type"] for f in findings)


# ---------------------------------------------------------------------------
# TC-HD-06  HSTS short max-age
# ---------------------------------------------------------------------------

def test_hsts_short_max_age():
    """TC-HD-06: HSTS max-age < 15768000 → Low severity finding."""
    headers = {**GOOD_HEADERS, "Strict-Transport-Security": "max-age=3600"}
    findings = scan_security_headers(URL, headers)
    hsts_f = [f for f in findings if "Short HTTP Strict Transport Security" in f["vuln_type"]]
    assert len(hsts_f) == 1
    assert hsts_f[0]["severity"] == "Low"


# ---------------------------------------------------------------------------
# TC-HD-07  HSTS long max-age → clean
# ---------------------------------------------------------------------------

def test_hsts_long_max_age_clean():
    """TC-HD-07: HSTS max-age ≥ 15768000 → no short-duration finding."""
    headers = {**GOOD_HEADERS, "Strict-Transport-Security": "max-age=31536000"}
    findings = scan_security_headers(URL, headers)
    hsts_f = [f for f in findings if "Short HTTP Strict Transport Security" in f["vuln_type"]]
    assert hsts_f == []


# ---------------------------------------------------------------------------
# TC-HD-08  Finding structure
# ---------------------------------------------------------------------------

def test_finding_structure():
    """TC-HD-08: Each finding contains all required keys."""
    findings = scan_security_headers(URL, {})
    for f in findings:
        for key in ("vuln_type", "url", "parameter", "severity", "evidence", "remediation"):
            assert key in f, f"Missing key '{key}' in finding: {f}"


# ---------------------------------------------------------------------------
# TC-HD-09  Case-insensitive header matching
# ---------------------------------------------------------------------------

def test_headers_case_insensitive():
    """TC-HD-09: Headers in lowercase are correctly matched (no false positives)."""
    lower_headers = {k.lower(): v for k, v in GOOD_HEADERS.items()}
    findings = scan_security_headers(URL, lower_headers)
    # All headers present → no missing-header findings
    missing = [f for f in findings if f["vuln_type"].startswith("Missing Security Header")]
    assert len(missing) == 0
