"""Tests for cspm-drift-sentinel.

Run:  pytest -v
"""

import pytest
from fastapi.testclient import TestClient

from cspm.app.main import app as api_app
from cspm.webhook.server import app as webhook_app


@pytest.fixture(scope="session")
def api_client():
    with TestClient(api_app) as client:
        yield client


@pytest.fixture(scope="session")
def webhook_client():
    with TestClient(webhook_app) as client:
        yield client
