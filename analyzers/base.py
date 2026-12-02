# analyzers/base.py
"""Secondary analyzer interface (Section 4.4). Analyzers never decide verified_repair."""
from __future__ import annotations

from pathlib import Path
from typing import Optional, Protocol

from models import AnalyzerResult


class Analyzer(Protocol):
    name: str

    def run(self, original_dir: Path, candidate_dir: Optional[Path]) -> AnalyzerResult: ...
