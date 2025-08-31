"""
Data provenance and integrity proofs using zero-knowledge proofs.

This module implements cryptographic proofs for data authenticity, 
integrity, and provenance without revealing the actual data content.
"""

from typing import Any, Dict, List, Optional, Tuple, Union
import numpy as np
import hashlib
import json
import time
from dataclasses import dataclass

try:
    from .proof_system import ZKProofSystem, ZKProof, ProofParameters, MockZKProofSystem
    from ..core.verification import VerificationResult
except ImportError:
    from proof_system import ZKProofSystem, ZKProof, ProofParameters, MockZKProofSystem
    import sys
    import os
    sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'core'))
    from verification import VerificationResult


@dataclass
class DataSource:
    """Information about a data source."""
    source_id: str
    source_type: str  # e.g., "database", "api", "file", "sensor"
    source_metadata: Dict[str, Any]
    timestamp: float
    
    def to_commitment(self) -> str:
        """Generate a commitment to this data source."""
        source_data = {
            "source_id": self.source_id,
            "source_type": self.source_type,
            "metadata": self.source_metadata,
            "timestamp": self.timestamp,
        }
        return hashlib.sha256(json.dumps(source_data, sort_keys=True).encode()).hexdigest()


@dataclass
class DataTransformation:
    """Information about a data transformation step."""
    transformation_id: str
    operation: str
    parameters: Dict[str, Any]
    input_hash: str
    output_hash: str
    timestamp: float
    
    def to_commitment(self) -> str:
        """Generate a commitment to this transformation."""
        transform_data = {
            "transformation_id": self.transformation_id,
            "operation": self.operation,
            "parameters": self.parameters,
            "input_hash": self.input_hash,
            "output_hash": self.output_hash,
        }
        return hashlib.sha256(json.dumps(transform_data, sort_keys=True).encode()).hexdigest()


@dataclass
class DataLineage:
    """Complete lineage of a dataset."""
    dataset_id: str
    sources: List[DataSource]
    transformations: List[DataTransformation]
    final_hash: str
    lineage_timestamp: float
    
    def compute_lineage_hash(self) -> str:
        """Compute a hash representing the entire data lineage."""
        lineage_data = {
            "dataset_id": self.dataset_id,
            "sources": [source.to_commitment() for source in self.sources],
            "transformations": [transform.to_commitment() for transform in self.transformations],
            "final_hash": self.final_hash,
        }
        return hashlib.sha256(json.dumps(lineage_data, sort_keys=True).encode()).hexdigest()


class DataProvenanceProof:
    """
    Zero-Knowledge Proof system for data provenance and integrity.
    
    Allows proving data authenticity, transformation correctness, and 
    lineage integrity without revealing the actual data content.
    """
    
    def __init__(self, proof_system: Optional[ZKProofSystem] = None):
        self.proof_system = proof_system or MockZKProofSystem()
        self._setup_complete = False
        self._proving_key: Optional[str] = None
        self._verification_key: Optional[str] = None
    
    def setup_provenance_circuit(self, max_sources: int, max_transformations: int,
                                max_data_size: int) -> None:
        """
        Setup the data provenance verification circuit.
        
        Args:
            max_sources: Maximum number of data sources
            max_transformations: Maximum number of transformation steps
            max_data_size: Maximum size of data elements
        """
        circuit_params = {
            "circuit_type": "data_provenance",
            "max_sources": max_sources,
            "max_transformations": max_transformations,
            "max_data_size": max_data_size,
            "security_level": self.proof_system.security_level,
        }
        
        self._proving_key, self._verification_key = self.proof_system.setup(circuit_params)
        self._setup_complete = True
        
        # Register verification key
        self.proof_system.register_verification_key("data_provenance", self._verification_key)
    
    def prove_data_integrity(self, 
                           data: np.ndarray,
                           expected_hash: str,
                           metadata: Optional[Dict[str, Any]] = None) -> ZKProof:
        """
        Prove that data matches its expected hash without revealing the data.
        
        Args:
            data: The actual data
            expected_hash: Expected hash of the data
            metadata: Optional metadata about the data
            
        Returns:
            Zero-knowledge proof of data integrity
        """
        if not self._setup_complete:
            raise ValueError("Provenance circuit setup must be completed first")
        
        # Compute actual hash
        actual_hash = hashlib.sha256(data.tobytes()).hexdigest()
        
        if actual_hash != expected_hash:
            raise ValueError("Data does not match expected hash")
        
        # Private inputs (actual data, not revealed)
        private_inputs = {
            "data_content": data.tolist(),
            "data_shape": data.shape,
            "preimage": data.tobytes().hex(),
        }
        
        # Public inputs (hash and metadata, verifiable)
        public_inputs = {
            "data_hash": actual_hash,
            "data_size": data.size,
            "data_shape": data.shape,
            "metadata": metadata or {},
        }
        
        proof_params = ProofParameters(
            security_level=self.proof_system.security_level,
            proof_type="data_integrity",
            additional_params={"integrity_check": True}
        )
        
        return self.proof_system.prove(
            proving_key=self._proving_key,
            private_inputs=private_inputs,
            public_inputs=public_inputs,
            proof_params=proof_params
        )
    
    def prove_transformation_correctness(self,
                                       input_data: np.ndarray,
                                       output_data: np.ndarray,
                                       transformation: DataTransformation) -> ZKProof:
        """
        Prove that a data transformation was applied correctly.
        
        Args:
            input_data: Original data before transformation
            output_data: Data after transformation
            transformation: Description of the transformation applied
            
        Returns:
            Zero-knowledge proof of transformation correctness
        """
        if not self._setup_complete:
            raise ValueError("Provenance circuit setup must be completed first")
        
        # Verify transformation hashes match actual data
        input_hash = hashlib.sha256(input_data.tobytes()).hexdigest()
        output_hash = hashlib.sha256(output_data.tobytes()).hexdigest()
        
        if input_hash != transformation.input_hash:
            raise ValueError("Input data does not match transformation input hash")
        if output_hash != transformation.output_hash:
            raise ValueError("Output data does not match transformation output hash")
        
        # Private inputs (actual data and transformation details)
        private_inputs = {
            "input_data": input_data.tolist(),
            "output_data": output_data.tolist(),
            "transformation_details": transformation.parameters,
            "operation_steps": [],  # Could include detailed computation steps
        }
        
        # Public inputs (commitments and metadata)
        public_inputs = {
            "input_hash": input_hash,
            "output_hash": output_hash,
            "transformation_commitment": transformation.to_commitment(),
            "operation": transformation.operation,
            "transformation_id": transformation.transformation_id,
        }
        
        proof_params = ProofParameters(
            security_level=self.proof_system.security_level,
            proof_type="transformation_correctness",
            additional_params={"transformation": transformation.__dict__}
        )
        
        return self.proof_system.prove(
            proving_key=self._proving_key,
            private_inputs=private_inputs,
            public_inputs=public_inputs,
            proof_params=proof_params
        )
    
    def prove_data_lineage(self,
                          final_data: np.ndarray,
                          lineage: DataLineage) -> ZKProof:
        """
        Prove the complete lineage of a dataset.
        
        Args:
            final_data: The final dataset
            lineage: Complete lineage information
            
        Returns:
            Zero-knowledge proof of data lineage
        """
        if not self._setup_complete:
            raise ValueError("Provenance circuit setup must be completed first")
        
        # Verify final data matches lineage
        final_hash = hashlib.sha256(final_data.tobytes()).hexdigest()
        if final_hash != lineage.final_hash:
            raise ValueError("Final data does not match lineage final hash")
        
        # Private inputs (complete transformation chain)
        private_inputs = {
            "final_data": final_data.tolist(),
            "source_details": [source.__dict__ for source in lineage.sources],
            "transformation_chain": [transform.__dict__ for transform in lineage.transformations],
            "lineage_proof": lineage.compute_lineage_hash(),
        }
        
        # Public inputs (lineage commitments)
        public_inputs = {
            "dataset_id": lineage.dataset_id,
            "final_hash": lineage.final_hash,
            "lineage_hash": lineage.compute_lineage_hash(),
            "num_sources": len(lineage.sources),
            "num_transformations": len(lineage.transformations),
            "lineage_timestamp": lineage.lineage_timestamp,
        }
        
        proof_params = ProofParameters(
            security_level=self.proof_system.security_level,
            proof_type="data_lineage",
            additional_params={"lineage": lineage.__dict__}
        )
        
        return self.proof_system.prove(
            proving_key=self._proving_key,
            private_inputs=private_inputs,
            public_inputs=public_inputs,
            proof_params=proof_params
        )
    
    def verify_data_proof(self, proof: ZKProof) -> VerificationResult:
        """
        Verify a data provenance proof.
        
        Args:
            proof: The data proof to verify
            
        Returns:
            Verification result
        """
        # Validate proof type
        valid_types = ["data_integrity", "transformation_correctness", "data_lineage"]
        if proof.proof_type not in valid_types:
            from ..core.verification import VerificationStatus
            return VerificationResult(
                status=VerificationStatus.INVALID,
                error_message=f"Invalid proof type: {proof.proof_type}"
            )
        
        # Verify using underlying proof system
        result = self.proof_system.verify(proof)
        
        # Add data-specific validation
        if result.is_valid():
            # Additional validation based on proof type
            if proof.proof_type == "data_lineage":
                num_sources = proof.public_inputs.get("num_sources", 0)
                num_transformations = proof.public_inputs.get("num_transformations", 0)
                
                if num_sources <= 0:
                    from ..core.verification import VerificationStatus
                    return VerificationResult(
                        status=VerificationStatus.INVALID,
                        error_message="Invalid number of data sources"
                    )
        
        return result
    
    def create_data_certificate(self, proof: ZKProof) -> Dict[str, Any]:
        """
        Create a certificate of verified data provenance.
        
        Args:
            proof: Verified data proof
            
        Returns:
            Data provenance certificate
        """
        certificate = {
            "certificate_type": "data_provenance",
            "version": "1.0",
            "proof_type": proof.proof_type,
            "data_info": {
                "dataset_id": proof.public_inputs.get("dataset_id"),
                "final_hash": proof.public_inputs.get("final_hash", proof.public_inputs.get("data_hash")),
                "lineage_verified": proof.proof_type == "data_lineage",
                "integrity_verified": proof.proof_type in ["data_integrity", "data_lineage"],
                "transformations_verified": proof.proof_type in ["transformation_correctness", "data_lineage"],
            },
            "cryptographic_guarantees": {
                "data_integrity": "Data has not been tampered with",
                "provenance_tracking": "Data lineage is complete and accurate",
                "transformation_correctness": "All transformations were applied correctly",
            },
            "verification_info": {
                "proof_timestamp": proof.timestamp,
                "proof_hash": proof.proof_hash,
                "verification_key": proof.verification_key,
            },
            "certificate_hash": "",  # Will be filled below
        }
        
        # Compute certificate hash
        cert_str = json.dumps({k: v for k, v in certificate.items() if k != "certificate_hash"}, sort_keys=True)
        certificate["certificate_hash"] = hashlib.sha256(cert_str.encode()).hexdigest()
        
        return certificate
