"""
Cryptographic primitives for the verifiable agent system.

This module provides real cryptographic implementations including:
- Elliptic curve operations
- Pedersen commitments
- Hash functions
- Zero-knowledge proof primitives
"""

from .primitives import (
    EllipticCurvePoint,
    PedersenCommitment,
    HashFunction,
    RandomOracle,
    generate_random_scalar,
    point_multiplication,
    point_addition,
)
from .commitments import CommitmentScheme, PedersenCommitmentScheme
from .hash import SHA256Hash, PoseidonHash
from .zkp_primitives import ZKProofPrimitives, SigmaProof

__all__ = [
    "EllipticCurvePoint",
    "PedersenCommitment", 
    "HashFunction",
    "RandomOracle",
    "generate_random_scalar",
    "point_multiplication",
    "point_addition",
    "CommitmentScheme",
    "PedersenCommitmentScheme",
    "SHA256Hash",
    "PoseidonHash",
    "ZKProofPrimitives",
    "SigmaProof",
]
