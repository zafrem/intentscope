"""Python bindings for the intentscope inspection engine."""

from .engine import Engine, builtin_packs
from .types import (
    DecodedBlob,
    InputTooLargeError,
    InvalidRulesError,
    Match,
    OutputResult,
    IntentscopeError,
    PreprocessResult,
    SanitizeResult,
    ScanResult,
    Span,
)

__all__ = [
    "DecodedBlob",
    "Engine",
    "InputTooLargeError",
    "InvalidRulesError",
    "Match",
    "OutputResult",
    "IntentscopeError",
    "PreprocessResult",
    "SanitizeResult",
    "ScanResult",
    "Span",
    "builtin_packs",
]
__version__ = "0.1.0"
