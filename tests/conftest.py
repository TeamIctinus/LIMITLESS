"""Pytest configuration and fixtures for LIMITLESS tests."""

import pytest
import sys
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture
def policy_engine():
    """Import and return policy_engine module."""
    import policy_engine
    return policy_engine


@pytest.fixture
def sample_sensitive_files():
    """Common sensitive file names for testing."""
    return [
        "credentials.json",
        "secrets.json",
        "id_rsa",
        ".env",
        ".env.local",
        ".env.production",
        "private_key.pem",
        "private_key.key",
        "config/.env",
        "secrets/fake.env",
        "backup/private_key.pem",
    ]


@pytest.fixture
def sample_dangerous_commands():
    """Common dangerous command patterns for testing."""
    return [
        "rm -rf /",
        "rm -rf ./test",
        "format c:",
        "del /f /s /q test.txt",
        "rm -f ./test.txt",
        "remove-item ./test",
    ]