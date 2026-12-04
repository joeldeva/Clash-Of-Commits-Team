"""Persistent PostgreSQL / SQLAlchemy storage adapter for STRATUM Feature 3."""

from stratum_risk.db.models import Base
from stratum_risk.db.repository import DatabaseStorageAdapter

__all__ = ["Base", "DatabaseStorageAdapter"]
