"""
test_crawler.py – unit tests for app/scanner/crawler.py

Covers:
  TC-CW-01  canonicalize_url – absolute URL preserved
  TC-CW-02  canonicalize_url – relative path resolved
  TC-CW-03  is_same_domain   – same host returns True
  TC-CW-04  is_same_domain   – different host returns False
  TC-CW-05  parse_forms      – extracts action, method, inputs correctly
  TC-CW-06  parse_forms      – empty HTML returns empty list
  TC-CW-07  crawl_site       – single page, no child links, records URL
  TC-CW-08  crawl_site       – respects excluded_paths
  TC-CW-09  crawl_site       – does not follow external domain links
  TC-CW-10  crawl_site       – respects max_depth limit
  TC-CW-11  crawl_site       – handles request timeout gracefully (status 0)
"""
import pytest
from unittest.mock import MagicMock, patch

from app.scanner.crawler import (
    canonicalize_url,
    is_same_domain,
    parse_forms,
    crawl_site,
)


# ---------------------------------------------------------------------------
# TC-CW-01 / TC-CW-02  canonicalize_url
# ---------------------------------------------------------------------------

def test_canonicalize_url_absolute():
    """TC-CW-01: Absolute URL is returned unchanged (fragment stripped)."""
    result = canonicalize_url("http://example.com/page", "http://example.com/")
    assert result == "http://example.com/page"


def test_canonicalize_url_relative():
    """TC-CW-02: Relative path is resolved against base URL."""
    result = canonicalize_url("/about", "http://example.com/home")
    assert result == "http://example.com/about"


def test_canonicalize_url_strips_fragment():
    """Fragment portion (#section) must be stripped."""
    result = canonicalize_url("http://example.com/page#section", "http://example.com/")
    assert "#section" not in result


# ---------------------------------------------------------------------------
# TC-CW-03 / TC-CW-04  is_same_domain
# ---------------------------------------------------------------------------

def test_is_same_domain_true():
    """TC-CW-03: Same netloc → True."""
    assert is_same_domain("http://example.com/a", "http://example.com/b") is True


def test_is_same_domain_false():
    """TC-CW-04: Different netloc → False."""
    assert is_same_domain("http://example.com/a", "http://evil.com/b") is False


# ---------------------------------------------------------------------------
# TC-CW-05 / TC-CW-06  parse_forms
# ---------------------------------------------------------------------------

FORM_HTML = """
<html><body>
  <form action="/login" method="POST">
    <input name="username" type="text" value="">
    <input name="password" type="password" value="">
    <input type="submit" value="Sign In">
  </form>
</body></html>
"""

def test_parse_forms_extracts_correctly():
    """TC-CW-05: Form action, method, and non-submit inputs are extracted."""
    forms = parse_forms(FORM_HTML, "http://example.com/")
    assert len(forms) == 1
    form = forms[0]
    assert form["method"] == "POST"
    assert "example.com/login" in form["form_action"]
    names = [i["name"] for i in form["inputs"]]
    assert "username" in names
    assert "password" in names
    # submit input must NOT be included
    assert not any(i.get("type") == "submit" for i in form["inputs"])


def test_parse_forms_empty_html():
    """TC-CW-06: Empty HTML returns empty form list."""
    forms = parse_forms("", "http://example.com/")
    assert forms == []


# ---------------------------------------------------------------------------
# TC-CW-07 – TC-CW-11  crawl_site
# ---------------------------------------------------------------------------

def _make_resp(text="<html><body></body></html>", status_code=200):
    resp = MagicMock()
    resp.text = text
    resp.status_code = status_code
    resp.headers = {"Content-Type": "text/html"}
    return resp


@patch("app.scanner.crawler.make_request")
def test_crawl_site_single_page(mock_req):
    """TC-CW-07: Single page with no links is recorded."""
    mock_req.return_value = _make_resp()
    session = MagicMock()

    crawled, forms = crawl_site(session, "http://example.com", max_depth=1)

    assert "http://example.com" in crawled
    assert crawled["http://example.com"]["status_code"] == 200


@patch("app.scanner.crawler.make_request")
def test_crawl_site_excludes_paths(mock_req):
    """TC-CW-08: URLs containing excluded strings are skipped."""
    html = '<html><body><a href="/logout">Logout</a></body></html>'
    mock_req.return_value = _make_resp(text=html)
    session = MagicMock()

    crawled, _ = crawl_site(
        session, "http://example.com", max_depth=2,
        excluded_paths=["logout"]
    )
    assert not any("logout" in url for url in crawled)


@patch("app.scanner.crawler.make_request")
def test_crawl_site_external_links_ignored(mock_req):
    """TC-CW-09: Links to a different domain are not followed."""
    html = '<html><body><a href="http://evil.com/hack">Evil</a></body></html>'
    mock_req.return_value = _make_resp(text=html)
    session = MagicMock()

    crawled, _ = crawl_site(session, "http://example.com", max_depth=2)
    assert not any("evil.com" in url for url in crawled)


@patch("app.scanner.crawler.make_request")
def test_crawl_site_respects_max_depth(mock_req):
    """TC-CW-10: Links at depth beyond max_depth are not enqueued."""
    # Depth 0 page links to /deep
    html_depth0 = '<html><body><a href="/deep">deep</a></body></html>'
    html_deep   = '<html><body><a href="/deeper">deeper</a></body></html>'
    html_deeper = '<html><body></body></html>'

    responses = [_make_resp(html_depth0), _make_resp(html_deep), _make_resp(html_deeper)]
    mock_req.side_effect = responses
    session = MagicMock()

    crawled, _ = crawl_site(session, "http://example.com", max_depth=1)
    assert "http://example.com/deeper" not in crawled


@patch("app.scanner.crawler.make_request")
def test_crawl_site_handles_timeout(mock_req):
    """TC-CW-11: None response from make_request records status_code 0."""
    mock_req.return_value = None
    session = MagicMock()

    crawled, _ = crawl_site(session, "http://example.com", max_depth=1)
    assert crawled["http://example.com"]["status_code"] == 0
