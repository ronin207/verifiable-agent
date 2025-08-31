"""
Hash functions for the verifiable agent.

This module implements various hash functions including SHA-256 and Poseidon
for use in zero-knowledge proofs and commitments.
"""

import hashlib
from typing import Union, List
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend


class HashFunction:
    """Base class for hash functions."""
    
    def hash(self, data: Union[bytes, str]) -> bytes:
        """Compute hash of data."""
        if isinstance(data, str):
            data = data.encode('utf-8')
        return self._hash_impl(data)
    
    def _hash_impl(self, data: bytes) -> bytes:
        """Implementation-specific hash function."""
        raise NotImplementedError
    
    def hash_to_scalar(self, data: Union[bytes, str], modulus: int) -> int:
        """Hash data to a scalar value modulo the given modulus."""
        hash_bytes = self.hash(data)
        return int.from_bytes(hash_bytes, 'big') % modulus


class SHA256Hash(HashFunction):
    """SHA-256 hash function."""
    
    def _hash_impl(self, data: bytes) -> bytes:
        """Compute SHA-256 hash."""
        return hashlib.sha256(data).digest()


class SHA3Hash(HashFunction):
    """SHA-3 hash function."""
    
    def _hash_impl(self, data: bytes) -> bytes:
        """Compute SHA-3 hash."""
        digest = hashes.Hash(hashes.SHA3_256(), backend=default_backend())
        digest.update(data)
        return digest.finalize()


class PoseidonHash(HashFunction):
    """Poseidon hash function (simplified implementation)."""
    
    def __init__(self, t: int = 3, rounds_f: int = 8, rounds_p: int = 57):
        """
        Initialize Poseidon hash function.
        
        Args:
            t: Number of field elements
            rounds_f: Number of full rounds
            rounds_p: Number of partial rounds
        """
        self.t = t
        self.rounds_f = rounds_f
        self.rounds_p = rounds_p
        
        # Simplified constants (in practice would use proper Poseidon constants)
        self.p = 2**256 - 2**32 - 2**9 - 2**8 - 2**7 - 2**6 - 2**4 - 1  # secp256k1 prime
        self.round_constants = [i % self.p for i in range(1000)]  # Simplified
    
    def _hash_impl(self, data: bytes) -> bytes:
        """Compute Poseidon hash (simplified implementation)."""
        # Convert bytes to field elements
        field_elements = self._bytes_to_field_elements(data)
        
        # Pad to t elements
        while len(field_elements) < self.t:
            field_elements.append(0)
        
        # Apply Poseidon permutation
        state = field_elements[:self.t]
        state = self._poseidon_permutation(state)
        
        # Return first element as hash
        return state[0].to_bytes(32, 'big')
    
    def _bytes_to_field_elements(self, data: bytes) -> List[int]:
        """Convert bytes to field elements."""
        elements = []
        for i in range(0, len(data), 32):
            chunk = data[i:i+32]
            if len(chunk) < 32:
                chunk = chunk.ljust(32, b'\x00')
            element = int.from_bytes(chunk, 'big') % self.p
            elements.append(element)
        return elements
    
    def _poseidon_permutation(self, state: List[int]) -> List[int]:
        """Apply Poseidon permutation (simplified)."""
        # This is a very simplified implementation
        # Real Poseidon would use proper round constants and S-boxes
        
        for round_idx in range(self.rounds_f + self.rounds_p):
            # Add round constants
            for i in range(len(state)):
                state[i] = (state[i] + self.round_constants[round_idx * len(state) + i]) % self.p
            
            # Apply S-box (simplified)
            if round_idx < self.rounds_f // 2 or round_idx >= self.rounds_f // 2 + self.rounds_p:
                # Full S-box
                for i in range(len(state)):
                    state[i] = pow(state[i], 5, self.p)
            else:
                # Partial S-box (only first element)
                state[0] = pow(state[0], 5, self.p)
        
        return state


class MerkleTreeHash:
    """Hash function optimized for Merkle trees."""
    
    def __init__(self, hash_function: HashFunction):
        self.hash_function = hash_function
    
    def hash_leaf(self, data: Union[bytes, str]) -> bytes:
        """Hash a leaf node."""
        if isinstance(data, str):
            data = data.encode('utf-8')
        return self.hash_function.hash(b'\x00' + data)
    
    def hash_internal(self, left: bytes, right: bytes) -> bytes:
        """Hash an internal node."""
        return self.hash_function.hash(b'\x01' + left + right)
    
    def hash_empty(self) -> bytes:
        """Hash of empty tree."""
        return self.hash_function.hash(b'\x02')


class HashChain:
    """Hash chain for sequential hashing."""
    
    def __init__(self, hash_function: HashFunction, initial_value: Union[bytes, str] = b''):
        self.hash_function = hash_function
        self.current_value = self.hash_function.hash(initial_value)
        self.chain_length = 0
    
    def update(self, data: Union[bytes, str]) -> bytes:
        """Update the hash chain with new data."""
        if isinstance(data, str):
            data = data.encode('utf-8')
        
        self.current_value = self.hash_function.hash(self.current_value + data)
        self.chain_length += 1
        return self.current_value
    
    def get_current_hash(self) -> bytes:
        """Get the current hash value."""
        return self.current_value
    
    def get_chain_length(self) -> int:
        """Get the length of the hash chain."""
        return self.chain_length


class RandomOracle:
    """Random oracle implementation using hash functions."""
    
    def __init__(self, hash_function: HashFunction):
        self.hash_function = hash_function
        self.counter = 0
    
    def query(self, *inputs: Union[bytes, str, int]) -> bytes:
        """Query the random oracle with inputs."""
        # Convert all inputs to bytes
        data = b""
        for inp in inputs:
            if isinstance(inp, bytes):
                data += inp
            elif isinstance(inp, str):
                data += inp.encode('utf-8')
            elif isinstance(inp, int):
                data += inp.to_bytes(32, 'big')
            else:
                raise ValueError(f"Unsupported input type: {type(inp)}")
        
        # Add counter for uniqueness
        data += self.counter.to_bytes(8, 'big')
        self.counter += 1
        
        return self.hash_function.hash(data)
    
    def query_to_scalar(self, *inputs: Union[bytes, str, int], modulus: int) -> int:
        """Query the random oracle and return a scalar value."""
        hash_bytes = self.query(*inputs)
        return int.from_bytes(hash_bytes, 'big') % modulus


class HashToCurve:
    """Hash-to-curve implementation for mapping data to elliptic curve points."""
    
    def __init__(self, hash_function: HashFunction):
        self.hash_function = hash_function
    
    def hash_to_point(self, data: Union[bytes, str]) -> tuple:
        """Hash data to a point on the curve (simplified)."""
        if isinstance(data, str):
            data = data.encode('utf-8')
        
        # Simplified hash-to-curve using try-and-increment
        counter = 0
        while True:
            hash_input = data + counter.to_bytes(4, 'big')
            hash_output = self.hash_function.hash(hash_input)
            
            # Try to create a point from the hash
            try:
                x = int.from_bytes(hash_output[:32], 'big')
                # In practice, would solve for y using curve equation
                y = x % (2**256 - 2**32 - 2**9 - 2**8 - 2**7 - 2**6 - 2**4 - 1)
                return (x, y)
            except:
                counter += 1
                if counter > 1000:  # Prevent infinite loop
                    raise ValueError("Could not hash to curve point")
