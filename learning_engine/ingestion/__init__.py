"""Ingestion package."""

from .finding import FindingIngestor
from .triage import TriageIngestor

__all__ = ["FindingIngestor", "TriageIngestor"]
