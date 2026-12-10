"""Local SQLite persistence package for ShadowTerm."""
from .db import ShadowTermDB, default_db_path

__all__ = ["ShadowTermDB", "default_db_path"]
