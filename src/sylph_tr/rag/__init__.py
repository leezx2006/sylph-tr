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
from .model_level import ModelLevelIndex, build_model_level_index
from .property_templates import (
    build_property_template_index,
    load_property_templates,
    retrieve_property_templates,
)
from .hybrid import HybridTamarinRetriever
from .governance import KnowledgeGovernanceIndex, build_governance
from .cross_protocol_graph import CrossProtocolGraphRag, build_cross_protocol_graph
from .semantic_vector import SemanticVectorIndex, build_semantic_vector_index
from .neural_vector import NeuralVectorStore, build_neural_vector_store
from .graphrag import DeterministicGraphRag, rerank_with_protocol_semantic_graph

__all__ = [
    "ObligationAwareRetriever",
    "RagChunk",
    "retrieval_query_from_workflow",
    "PROPERTY_FAMILIES",
    "SourceSpec",
    "build_paper_aligned_index",
    "retrieve_paper_aligned",
    "build_model_catalog",
    "ModelLevelIndex",
    "build_model_level_index",
    "retrieve_models",
    "build_property_template_index",
    "load_property_templates",
    "retrieve_property_templates",
    "HybridTamarinRetriever",
    "KnowledgeGovernanceIndex",
    "build_governance",
    "CrossProtocolGraphRag",
    "build_cross_protocol_graph",
    "SemanticVectorIndex",
    "build_semantic_vector_index",
    "NeuralVectorStore",
    "DeterministicGraphRag",
    "rerank_with_protocol_semantic_graph",
    "build_neural_vector_store",
]
