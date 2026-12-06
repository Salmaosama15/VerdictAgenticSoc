"""Shared query validation exception for NOna."""


class QueryGuardError(Exception):
    """Raised when a query request is rejected. Deterministic - same input, same verdict."""
