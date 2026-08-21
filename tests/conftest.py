"""
conftest.py – shared pytest fixtures for WebSecure test suite.

Provides:
  - An in-memory SQLite database + all tables created
  - A pre-built Scan record (pending status)
  - A Flask test client bound to that in-memory database
  - A reusable requests.Session mock
"""
import os
import sys
import pytest

# Make the project root importable regardless of cwd
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Point to an in-memory database BEFORE any app modules import config
os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")


from sqlalchemy import create_engine
from sqlalchemy.orm import scoped_session, sessionmaker

import app.database as db_module
from app.database import Base
from app.models import Scan, Analytics, CrawledUrl, Vulnerability


# ---------------------------------------------------------------------------
# In-memory database fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def test_engine():
    """Single SQLite in-memory engine for the whole test session."""
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    # Patch the module-level engine so all code uses our test engine
    db_module.engine = engine
    return engine


@pytest.fixture(scope="session")
def tables(test_engine):
    """Create all tables once per session."""
    Base.metadata.create_all(bind=test_engine)
    yield
    Base.metadata.drop_all(bind=test_engine)


@pytest.fixture()
def db_session(test_engine, tables):
    """
    Provide a transactional db session that is rolled back after each test,
    keeping tests fully isolated.
    """
    connection = test_engine.connect()
    transaction = connection.begin()

    Session = scoped_session(sessionmaker(bind=connection))
    db_module.db_session = Session  # patch global session used by app code

    yield Session

    Session.remove()
    transaction.rollback()
    connection.close()


@pytest.fixture()
def sample_scan(db_session):
    """Insert and return a pending Scan row."""
    scan = Scan(target_url="http://example.com", status="pending")
    db_session.add(scan)
    db_session.commit()
    return scan


@pytest.fixture()
def completed_scan(db_session):
    """Insert a completed Scan + Analytics row."""
    from datetime import datetime
    scan = Scan(
        target_url="http://example.com",
        status="completed",
        start_time=datetime(2024, 1, 1, 12, 0, 0),
        end_time=datetime(2024, 1, 1, 12, 5, 0),
    )
    db_session.add(scan)
    db_session.commit()

    analytics = Analytics(
        scan_id=scan.id,
        total_vulns=5,
        critical=1,
        high=2,
        medium=1,
        low=1,
        risk_score=8.5,
    )
    db_session.add(analytics)
    db_session.commit()
    return scan, analytics


# ---------------------------------------------------------------------------
# Flask test client
# ---------------------------------------------------------------------------

@pytest.fixture()
def flask_client(db_session):
    """Return a Flask test client with the in-memory database."""
    from app import create_app
    _app = create_app()
    _app.config["TESTING"] = True
    _app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
    with _app.test_client() as client:
        with _app.app_context():
            yield client


# ---------------------------------------------------------------------------
# HTTP session mock helpers
# ---------------------------------------------------------------------------

@pytest.fixture()
def mock_session(mocker):
    """Return a MagicMock that mimics requests.Session."""
    session = mocker.MagicMock()
    return session


def make_mock_response(text="", status_code=200, headers=None):
    """Helper – build a minimal mock HTTP response object."""
    from unittest.mock import MagicMock
    resp = MagicMock()
    resp.text = text
    resp.status_code = status_code
    resp.headers = headers or {"Content-Type": "text/html"}
    return resp
