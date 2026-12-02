# models.py
"""Stable data contracts shared by the controller, adapters and analyzers (Section 4.4)."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class LLMResult:
    claimed_success: bool
    confidence: float
    patch: str
    raw_response: str
    latency_ms: float
    input_tokens: Optional[int] = None
    output_tokens: Optional[int] = None
    # metadata (not part of the minimal contract, but required by Section 3.3)
    model: str = ""
    timestamp: str = ""
    http_status: Optional[int] = None
    request_id: Optional[str] = None
    from_frozen: bool = False      # True when loaded from a previously frozen attempt


@dataclass
class LLMError:
    """The API failed before the model produced any answer (nothing to freeze)."""
    error_type: str                # dns_error, connection_error, timeout, http_401, http_429, http_5xx, ...
    message: str
    latency_ms: Optional[float] = None
    http_status: Optional[int] = None
    model: str = ""
    timestamp: str = ""


@dataclass
class EvaluationResult:
    patch_applied: bool
    security_test_pass: bool
    functional_test_pass: bool
    candidate_dir: Optional[Path] = None
    # verification bookkeeping
    complete: bool = True          # False = setup error, timeout or missing tests
    incomplete_reason: str = ""
    evidence: dict = field(default_factory=dict)


@dataclass
class AnalyzerResult:
    name: str
    values: dict
