"""Extensible ecosystem connector abstractions for STRATUM Dependency Mapper.

Currently implements npm; reserves clean interfaces for PyPI, Go, and Cargo without
implementing unused connectors prematurely.
"""

from __future__ import annotations

from typing import Any, Protocol

from stratum_risk.models import (
    CoverageWarning,
    DepsDevDependenciesResponse,
    Ecosystem,
    EvidenceRef,
)


class EcosystemConnector(Protocol):
    """Abstract connector protocol for future multi-ecosystem support."""

    ecosystem: Ecosystem

    def get_package(
        self, name: str
    ) -> tuple[dict[str, Any] | None, EvidenceRef | None, CoverageWarning | None]: ...

    def get_version(
        self, name: str, version: str
    ) -> tuple[dict[str, Any] | None, EvidenceRef | None, CoverageWarning | None]: ...

    def get_dependencies(
        self, name: str, version: str
    ) -> tuple[DepsDevDependenciesResponse | None, EvidenceRef | None, list[CoverageWarning]]: ...


SUPPORTED_ECOSYSTEMS: tuple[Ecosystem, ...] = ("npm",)
RESERVED_ECOSYSTEMS: tuple[Ecosystem, ...] = ("pypi", "go", "cargo")
