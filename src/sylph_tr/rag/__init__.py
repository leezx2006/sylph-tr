"""Minimal raw-Tamarin classification surface required by Paper A."""

from .model_catalog import SourceModel, classify_model
from .paper_aligned import SourceSpec

__all__ = ["SourceModel", "SourceSpec", "classify_model"]
