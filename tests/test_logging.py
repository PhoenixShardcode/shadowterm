import logging

from shadowterm.logging_setup import setup_logging


def test_log_file_created(tmp_path):
    path = tmp_path / "logs" / "st.log"
    assert setup_logging("INFO", path) == path
    logging.getLogger("shadowterm").info("hello")
    assert "hello" in path.read_text()


def test_unwritable_log_dir_returns_none(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    assert setup_logging("INFO", blocker / "st.log") is None
