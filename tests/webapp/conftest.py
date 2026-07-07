import sys
from pathlib import Path

# Add webapp/backend to python path so app is importable
backend_dir = Path(__file__).resolve().parent.parent.parent / "webapp" / "backend"
sys.path.insert(0, str(backend_dir))

import pytest
from fastapi.testclient import TestClient
from app.main import app

@pytest.fixture
def client() -> TestClient:
    return TestClient(app)
