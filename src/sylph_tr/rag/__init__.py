"""Retrieval components for obligation-guided Tamarin generation."""

from .retriever import (
    ObligationAwareRetriever,
    RagChunk,
    retrieval_query_from_workflow,
)
from .paper_aligned import (
    PROPERTY_FAMILIES,
    SourceSpec,
    build_index as build_paper_aligned_index,
    retrieve as retrieve_paper_aligned,
)
from .model_catalog import (
    build_model_catalog,
    retrieve_models,
)
from .property_templates import (
    build_property_template_index,
    load_property_templates,
    retrieve_property_templates,
)
from .hybrid import HybridTamarinRetriever
from .semantic_vector import SemanticVectorIndex, build_semantic_vector_index
from .neural_vector import NeuralVectorStore, build_neural_vector_store

__all__ = [
    "ObligationAwareRetriever",
    "RagChunk",
    "retrieval_query_from_workflow",
    "PROPERTY_FAMILIES",
    "SourceSpec",
    "build_paper_aligned_index",
    "retrieve_paper_aligned",
    "build_model_catalog",
    "retrieve_models",
    "build_property_template_index",
    "load_property_templates",
    "retrieve_property_templates",
    "HybridTamarinRetriever",
    "SemanticVectorIndex",
    "build_semantic_vector_index",
    "NeuralVectorStore",
    "build_neural_vector_store",
]
