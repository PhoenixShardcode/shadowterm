"""Configuration loading (TOML). Defaults are built in, so ShadowTerm runs with no config file."""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:  # Python 3.10 (e.g. Linux Mint 21): use the tomli backport
    import tomli as tomllib

VALID_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
DEFAULT_SOURCE = "built-in defaults"


class ConfigError(Exception):
    """Raised when a config file is missing (if explicitly requested) or invalid."""


@dataclass(frozen=True)
class Settings:
    refresh_seconds: float = 2.0
    log_level: str = "INFO"
    source: str = DEFAULT_SOURCE
    netwatch_enabled: bool = True
    netwatch_interface: str | None = None
    netwatch_allowed_interfaces: tuple[str, ...] = ()
    database_path: str | None = None


def candidate_paths(explicit: str | None = None) -> list[Path]:
    if explicit:
        return [Path(explicit).expanduser()]
    paths: list[Path] = []
    env = os.environ.get("SHADOWTERM_CONFIG")
    if env:
        paths.append(Path(env).expanduser())
    xdg = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    paths.append(Path(xdg) / "shadowterm" / "settings.toml")
    paths.append(Path("config") / "settings.toml")
    return paths


def load_settings(explicit: str | None = None) -> Settings:
    """Load settings from the first existing file; fall back to defaults."""
    if explicit and not Path(explicit).expanduser().is_file():
        raise ConfigError(f"config file not found: {explicit}")
    for path in candidate_paths(explicit):
        if path.is_file():
            return _parse(path)
    return Settings()


def _parse(path: Path) -> Settings:
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {path}: {exc}") from exc

    general = data.get("general", {})
    if not isinstance(general, dict):
        raise ConfigError("[general] must be a table")
    defaults = Settings()

    refresh = general.get("refresh_seconds", defaults.refresh_seconds)
    if isinstance(refresh, bool) or not isinstance(refresh, (int, float)):
        raise ConfigError("general.refresh_seconds must be a number")
    if not 0.5 <= refresh <= 60:
        raise ConfigError("general.refresh_seconds must be between 0.5 and 60")

    level = general.get("log_level", defaults.log_level)
    if not isinstance(level, str) or level.upper() not in VALID_LOG_LEVELS:
        raise ConfigError(f"general.log_level must be one of {', '.join(VALID_LOG_LEVELS)}")

    netwatch = data.get("netwatch", {})
    if not isinstance(netwatch, dict):
        raise ConfigError("[netwatch] must be a table")

    nw_enabled = netwatch.get("enabled", defaults.netwatch_enabled)
    if not isinstance(nw_enabled, bool):
        raise ConfigError("netwatch.enabled must be a boolean")

    nw_iface = netwatch.get("interface", defaults.netwatch_interface)
    if nw_iface is not None:
        if not isinstance(nw_iface, str):
            raise ConfigError("netwatch.interface must be a string")
        nw_iface = nw_iface.strip() or None

    nw_allowed_raw = netwatch.get("allowed_interfaces", [])
    if not isinstance(nw_allowed_raw, list) or not all(
        isinstance(item, str) and item.strip() for item in nw_allowed_raw
    ):
        raise ConfigError("netwatch.allowed_interfaces must be a list of non-empty strings")
    nw_allowed = tuple(item.strip() for item in nw_allowed_raw)

    database = data.get("database", {})
    if not isinstance(database, dict):
        raise ConfigError("[database] must be a table")
    db_path = database.get("path", defaults.database_path)
    if db_path is not None:
        if not isinstance(db_path, str):
            raise ConfigError("database.path must be a string")
        db_path = db_path.strip() or None

    return Settings(
        refresh_seconds=float(refresh),
        log_level=level.upper(),
        source=str(path),
        netwatch_enabled=nw_enabled,
        netwatch_interface=nw_iface,
        netwatch_allowed_interfaces=nw_allowed,
        database_path=db_path,
    )
