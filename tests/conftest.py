"""Shared pytest configuration ensuring tests never write to production soar_lite.db."""

from pathlib import Path
from unittest.mock import patch

import pytest

from soar_lite.config import settings
from soar_lite.database import db_service


@pytest.fixture(scope="session", autouse=True)
def isolate_test_database(tmp_path_factory):
    """Redirect settings.SQLITE_DB_PATH to an isolated temp database for the entire pytest session."""
    temp_dir: Path = tmp_path_factory.mktemp("soar_test_db")
    test_db_path = temp_dir / "pytest_soar_lite.db"
    with patch.object(settings, "SQLITE_DB_PATH", test_db_path):
        db_service.using_supabase = False
        db_service.fleet_tables_ready = False
        db_service._init_sqlite()
        yield test_db_path
