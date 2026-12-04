"""External registry, lockfile, and dependency graph API clients."""

from stratum_risk.clients.base import (
    RESERVED_ECOSYSTEMS,
    SUPPORTED_ECOSYSTEMS,
    EcosystemConnector,
)
from stratum_risk.clients.deps_dev import DepsDevClient, encode_npm_name, encode_version
from stratum_risk.clients.npm_lockfile import NpmLockfileResolver, parse_package_lock_to_graph
from stratum_risk.clients.npm_registry import NpmRegistryClient

__all__ = [
    "DepsDevClient",
    "EcosystemConnector",
    "NpmLockfileResolver",
    "NpmRegistryClient",
    "RESERVED_ECOSYSTEMS",
    "SUPPORTED_ECOSYSTEMS",
    "encode_npm_name",
    "encode_version",
    "parse_package_lock_to_graph",
]
