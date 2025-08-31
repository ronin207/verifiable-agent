"""
Core verification types and utilities for the verifiable agent system.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional, List
from enum import Enum
import hashlib
import json


class VerificationStatus(Enum):
    """Status of a verification operation."""
    PENDING = "pending"
    VERIFIED = "verified"
    FAILED = "failed"
    INVALID = "invalid"


@dataclass
class VerificationResult:
    """Result of a verification operation."""
    status: VerificationStatus
    proof_hash: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None
    error_message: Optional[str] = None
    verification_time: Optional[float] = None
    
    def is_valid(self) -> bool:
        """Check if the verification result is valid."""
        return self.status == VerificationStatus.VERIFIED
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary representation."""
        return {
            "status": self.status.value,
            "proof_hash": self.proof_hash,
            "metadata": self.metadata,
            "error_message": self.error_message,
            "verification_time": self.verification_time,
        }


class VerificationError(Exception):
    """Exception raised when verification fails."""
    
    def __init__(self, message: str, verification_result: Optional[VerificationResult] = None):
        super().__init__(message)
        self.verification_result = verification_result


def compute_proof_hash(proof_data: Dict[str, Any]) -> str:
    """Compute a cryptographic hash of proof data."""
    # Sort keys to ensure deterministic hashing
    sorted_data = json.dumps(proof_data, sort_keys=True, default=str)
    return hashlib.sha256(sorted_data.encode()).hexdigest()


def verify_proof_integrity(proof_data: Dict[str, Any], expected_hash: str) -> bool:
    """Verify the integrity of proof data using its hash."""
    computed_hash = compute_proof_hash(proof_data)
    return computed_hash == expected_hash


class VerificationRegistry:
    """Registry to track verification results and proof chains."""
    
    def __init__(self):
        self._results: Dict[str, VerificationResult] = {}
        self._proof_chain: List[str] = []
    
    def register_result(self, operation_id: str, result: VerificationResult) -> None:
        """Register a verification result."""
        self._results[operation_id] = result
        if result.proof_hash:
            self._proof_chain.append(result.proof_hash)
    
    def get_result(self, operation_id: str) -> Optional[VerificationResult]:
        """Get a verification result by operation ID."""
        return self._results.get(operation_id)
    
    def get_proof_chain(self) -> List[str]:
        """Get the chain of proof hashes."""
        return self._proof_chain.copy()
    
    def verify_chain_integrity(self) -> bool:
        """Verify the integrity of the entire proof chain."""
        # This could implement more sophisticated chain verification
        # For now, just check that all registered results are valid
        return all(result.is_valid() for result in self._results.values())
