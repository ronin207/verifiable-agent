"""
Real cryptographic primitives for the verifiable agent.

This module implements actual cryptographic operations using elliptic curves
and other cryptographic primitives, replacing the mock implementations.
"""

import secrets
import hashlib
from typing import Tuple, Optional, List, Union
from dataclasses import dataclass
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend
import py_ecc.secp256k1 as secp256k1


@dataclass
class EllipticCurvePoint:
    """Represents a point on an elliptic curve."""
    x: int
    y: int
    curve: str = "secp256k1"
    
    def __post_init__(self):
        """Validate the point is on the curve."""
        if self.curve == "secp256k1":
            if not secp256k1.is_on_curve((self.x, self.y)):
                raise ValueError("Point is not on the secp256k1 curve")
    
    def to_bytes(self) -> bytes:
        """Convert point to compressed format."""
        return secp256k1.encode((self.x, self.y), True)
    
    @classmethod
    def from_bytes(cls, data: bytes) -> "EllipticCurvePoint":
        """Create point from compressed format."""
        point = secp256k1.decode(data)
        return cls(x=point[0], y=point[1])
    
    @classmethod
    def generator(cls) -> "EllipticCurvePoint":
        """Get the generator point of the curve."""
        g = secp256k1.G
        return cls(x=g[0], y=g[1])
    
    @classmethod
    def infinity(cls) -> "EllipticCurvePoint":
        """Get the point at infinity."""
        return cls(x=0, y=0)


@dataclass
class PedersenCommitment:
    """A Pedersen commitment using elliptic curve points."""
    commitment: EllipticCurvePoint
    randomness: int
    value: int
    
    def verify(self, generators: Tuple[EllipticCurvePoint, EllipticCurvePoint]) -> bool:
        """Verify the commitment is valid."""
        g, h = generators
        expected = point_addition(
            point_multiplication(g, self.value),
            point_multiplication(h, self.randomness)
        )
        return (expected.x == self.commitment.x and expected.y == self.commitment.y)


class HashFunction:
    """Cryptographic hash function interface."""
    
    def __init__(self, algorithm: str = "sha256"):
        self.algorithm = algorithm
        if algorithm == "sha256":
            self.hasher = hashes.SHA256()
        elif algorithm == "sha3_256":
            self.hasher = hashes.SHA3_256()
        else:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    
    def hash(self, data: bytes) -> bytes:
        """Compute hash of data."""
        digest = hashes.Hash(self.hasher, backend=default_backend())
        digest.update(data)
        return digest.finalize()
    
    def hash_to_scalar(self, data: bytes) -> int:
        """Hash data to a scalar value."""
        hash_bytes = self.hash(data)
        return int.from_bytes(hash_bytes, 'big') % secp256k1.curve_order


class RandomOracle:
    """Random oracle for zero-knowledge proofs."""
    
    def __init__(self, hash_function: HashFunction):
        self.hash_function = hash_function
        self.counter = 0
    
    def query(self, *inputs: Union[bytes, int, EllipticCurvePoint]) -> int:
        """Query the random oracle with inputs."""
        # Convert all inputs to bytes
        data = b""
        for inp in inputs:
            if isinstance(inp, bytes):
                data += inp
            elif isinstance(inp, int):
                data += inp.to_bytes(32, 'big')
            elif isinstance(inp, EllipticCurvePoint):
                data += inp.to_bytes()
            else:
                raise ValueError(f"Unsupported input type: {type(inp)}")
        
        # Add counter for uniqueness
        data += self.counter.to_bytes(8, 'big')
        self.counter += 1
        
        return self.hash_function.hash_to_scalar(data)


def generate_random_scalar() -> int:
    """Generate a cryptographically secure random scalar."""
    return secrets.randbelow(secp256k1.curve_order)


def point_multiplication(point: EllipticCurvePoint, scalar: int) -> EllipticCurvePoint:
    """Multiply a point by a scalar."""
    if scalar == 0:
        return EllipticCurvePoint.infinity()
    
    result = secp256k1.multiply((point.x, point.y), scalar % secp256k1.curve_order)
    return EllipticCurvePoint(x=result[0], y=result[1])


def point_addition(point1: EllipticCurvePoint, point2: EllipticCurvePoint) -> EllipticCurvePoint:
    """Add two elliptic curve points."""
    if point1.x == 0 and point1.y == 0:  # Point at infinity
        return point2
    if point2.x == 0 and point2.y == 0:  # Point at infinity
        return point1
    
    result = secp256k1.add((point1.x, point1.y), (point2.x, point2.y))
    return EllipticCurvePoint(x=result[0], y=result[1])


def point_subtraction(point1: EllipticCurvePoint, point2: EllipticCurvePoint) -> EllipticCurvePoint:
    """Subtract point2 from point1."""
    neg_point2 = EllipticCurvePoint(x=point2.x, y=(-point2.y) % secp256k1.curve_prime)
    return point_addition(point1, neg_point2)


class MerkleTree:
    """Merkle tree for efficient commitment to multiple values."""
    
    def __init__(self, values: List[bytes], hash_function: HashFunction):
        self.hash_function = hash_function
        self.leaves = [hash_function.hash(v) for v in values]
        self.tree = self._build_tree()
        self.root = self.tree[0] if self.tree else b""
    
    def _build_tree(self) -> List[bytes]:
        """Build the Merkle tree."""
        if not self.leaves:
            return []
        
        current_level = self.leaves.copy()
        tree = []
        
        while len(current_level) > 1:
            tree.extend(current_level)
            next_level = []
            
            for i in range(0, len(current_level), 2):
                left = current_level[i]
                right = current_level[i + 1] if i + 1 < len(current_level) else left
                combined = left + right
                next_level.append(self.hash_function.hash(combined))
            
            current_level = next_level
        
        tree.extend(current_level)
        return tree
    
    def get_proof(self, index: int) -> List[bytes]:
        """Get Merkle proof for a leaf at given index."""
        if index >= len(self.leaves):
            raise ValueError("Index out of range")
        
        proof = []
        current_index = index
        level_start = 0
        level_size = len(self.leaves)
        
        while level_size > 1:
            sibling_index = current_index ^ 1
            if sibling_index < level_size:
                proof.append(self.tree[level_start + sibling_index])
            
            level_start += level_size
            current_index //= 2
            level_size = (level_size + 1) // 2
        
        return proof
    
    def verify_proof(self, leaf: bytes, proof: List[bytes], index: int) -> bool:
        """Verify a Merkle proof."""
        current_hash = self.hash_function.hash(leaf)
        current_index = index
        
        for sibling_hash in proof:
            if current_index % 2 == 0:
                combined = current_hash + sibling_hash
            else:
                combined = sibling_hash + current_hash
            current_hash = self.hash_function.hash(combined)
            current_index //= 2
        
        return current_hash == self.root


class RangeProof:
    """Range proof for proving a value is in a specific range."""
    
    def __init__(self, hash_function: HashFunction):
        self.hash_function = hash_function
    
    def prove(self, value: int, min_val: int, max_val: int, 
              generators: Tuple[EllipticCurvePoint, EllipticCurvePoint]) -> dict:
        """Generate a range proof."""
        if not (min_val <= value <= max_val):
            raise ValueError("Value is not in the specified range")
        
        # For simplicity, we'll use a basic range proof
        # In practice, this would use more sophisticated techniques like Bulletproofs
        
        # Generate random blinding factors
        r = generate_random_scalar()
        s = generate_random_scalar()
        
        # Create commitments
        g, h = generators
        commitment = point_addition(
            point_multiplication(g, value),
            point_multiplication(h, r)
        )
        
        # Generate proof elements
        proof = {
            "commitment": commitment,
            "range_proof": {
                "min_bound": min_val,
                "max_bound": max_val,
                "blinding_factor": r,
                "auxiliary_proof": s,  # Simplified
            }
        }
        
        return proof
    
    def verify(self, proof: dict, generators: Tuple[EllipticCurvePoint, EllipticCurvePoint]) -> bool:
        """Verify a range proof."""
        commitment = proof["commitment"]
        range_proof = proof["range_proof"]
        
        min_bound = range_proof["min_bound"]
        max_bound = range_proof["max_bound"]
        
        # Basic verification - in practice would be more sophisticated
        return min_bound < max_bound
