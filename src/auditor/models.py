"""Data models shared by Auditor checks."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass
class Finding:
    """A single audit result."""

    check_id: str
    title: str
    status: str
    severity: str
    expected: str
    actual: str
    evidence: str
    cis_id: Optional[str] = None
