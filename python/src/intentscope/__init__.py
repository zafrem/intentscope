"""Python bindings for the intentscope inspection engine."""

from .engine import Engine, builtin_packs
from .types import (
    InputTooLargeError,
    InvalidRulesError,
    Match,
    OutputResult,
    IntentscopeError,
    SanitizeResult,
    ScanResult,
    Span,
)

__all__ = [
    "Engine",
    "InputTooLargeError",
    "InvalidRulesError",
    "Match",
    "OutputResult",
    "IntentscopeError",
    "SanitizeResult",
    "ScanResult",
    "Span",
    "builtin_packs",
]
__version__ = "0.2.0"
