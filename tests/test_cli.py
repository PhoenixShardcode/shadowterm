"""Tests for the ShadowTerm CLI entry point and subcommand dispatch."""
from __future__ import annotations

import pytest

from shadowterm import __version__
from shadowterm.cli import main


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("SHADOWTERM_CONFIG", raising=False)
    monkeypatch.delenv("SHADOWTERM_DB", raising=False)


def test_help_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    assert "shadowterm" in capsys.readouterr().out.lower()


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_info_reports_version_and_config(capsys):
    assert main(["info"]) == 0
    out = capsys.readouterr().out
    assert f"ShadowTerm {__version__}" in out
    assert "config" in out
    assert "database" in out


def test_bad_config_exits_2(tmp_path, capsys):
    bad_cfg = tmp_path / "bad.toml"
    bad_cfg.write_text("not valid toml [", encoding="utf-8")
    assert main(["--config", str(bad_cfg), "info"]) == 2
    assert "config error" in capsys.readouterr().err.lower()


def test_syswatch_command_outputs_metrics(capsys):
    assert main(["syswatch", "--top", "3"]) == 0
    out = capsys.readouterr().out
    assert "CPU" in out


def test_netwatch_command_outputs_interfaces(capsys):
    assert main(["netwatch"]) == 0
    out = capsys.readouterr().out
    assert out.strip() != ""


def test_logs_subcommand_returns_zero(capsys):
    assert main(["logs"]) == 0
    assert "LOGWATCH" in capsys.readouterr().out
    assert main(["logs", "sources"]) == 0
    assert "LOGWATCH SOURCES" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("subcommand", "expected_header"),
    [
        ("threatwatch", "THREATWATCH"),
        ("darkwatch", "DARKWATCH"),
    ],
)
def test_threat_and_darkwatch_subcommands(subcommand, expected_header, capsys):
    assert main([subcommand]) == 0
    assert expected_header in capsys.readouterr().out


def test_forensics_subcommands(tmp_path, capsys):
    sample = tmp_path / "evidence.txt"
    sample.write_text("shadowterm cli test\n", encoding="utf-8")
    assert main(["forensics", "hash", str(sample)]) == 0
    assert "SHA-256" in capsys.readouterr().out
    assert main(["forensics", "case", "list"]) == 0
    assert "Database" in capsys.readouterr().out


def test_no_command_invokes_tui(monkeypatch):
    called = {}

    def fake_launch_tui(settings=None, log_file=None, **_kwargs):
        called["settings"] = settings
        called["log_file"] = log_file
        return 0

    import shadowterm.interface.dashboard as dashboard_mod

    monkeypatch.setattr(dashboard_mod, "launch_tui", fake_launch_tui)
    assert main([]) == 0
    assert called["settings"] is not None
