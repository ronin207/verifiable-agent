"""
Verifiable Agent: Cryptographically Secure AI Pipeline

A framework for implementing end-to-end verifiable AI pipelines using 
zero-knowledge proofs to ensure data provenance, training integrity, 
and inference correctness.
"""

__version__ = "0.1.0"
__author__ = "Your Name"

from .core import VerifiableAgent, PipelineOrchestrator
from .zkp import ZKProofSystem, ZKProofOfTraining, ZKProofOfInference

__all__ = [
    "VerifiableAgent",
    "PipelineOrchestrator", 
    "ZKProofSystem",
    "ZKProofOfTraining",
    "ZKProofOfInference",
]
