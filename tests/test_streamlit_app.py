"""Tests for the read-only Streamlit dashboard."""

from pathlib import Path
from streamlit.testing.v1 import AppTest


def test_readonly_streamlit_dashboard_renders():
    """Verify read-only Streamlit dashboard renders without exception."""
    app_path = Path(__file__).resolve().parents[1] / "streamlit_app.py"
    app = AppTest.from_file(str(app_path)).run(timeout=10)

    assert not app.exception
    # Check that tabs are rendered
    assert len(app.tabs) == 4
