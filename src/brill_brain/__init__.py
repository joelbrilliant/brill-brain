"""brill-brain: a zero-model, local SQLite memory ledger and cross-harness session archive."""

__version__ = "1.1.0"
SCHEMA_VERSION = 2


class BrillBrainError(Exception):
    """Base class for user-facing brill-brain errors caught by the CLI."""
