import pytest

from shadowterm.config import DEFAULT_SOURCE, ConfigError, load_settings


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("SHADOWTERM_CONFIG", raising=False)


def test_defaults_without_file():
    s = load_settings()
    assert s.refresh_seconds == 2.0 and s.log_level == "INFO" and s.source == DEFAULT_SOURCE


def test_explicit_file_overrides(tmp_path):
    f = tmp_path / "s.toml"
    f.write_text('[general]\nrefresh_seconds = 5\nlog_level = "debug"\n')
    s = load_settings(str(f))
    assert s.refresh_seconds == 5.0 and s.log_level == "DEBUG" and s.source == str(f)


def test_missing_explicit_file_raises(tmp_path):
    with pytest.raises(ConfigError):
        load_settings(str(tmp_path / "nope.toml"))


@pytest.mark.parametrize("body", [
    '[general]\nrefresh_seconds = "fast"\n',
    "[general]\nrefresh_seconds = 0\n",
    "[general]\nrefresh_seconds = true\n",
    '[general]\nlog_level = "LOUD"\n',
    "this is not toml [",
])
def test_invalid_config_raises(tmp_path, body):
    f = tmp_path / "bad.toml"
    f.write_text(body)
    with pytest.raises(ConfigError):
        load_settings(str(f))
