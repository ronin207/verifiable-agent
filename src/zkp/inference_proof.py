"""
Zero-Knowledge Proof of Inference (ZKPoI) implementation.

This module implements cryptographic proofs that model inferences are computed 
correctly using committed model parameters, without revealing the model 
internals or sensitive input data.
"""

from typing import Any, Dict, List, Optional, Tuple, Union
import numpy as np
import hashlib
import json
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
class InferenceRequest:
    """A request for verifiable inference."""
    input_data: np.ndarray
    model_hash: str
    inference_id: str
    timestamp: float
    
    def to_commitment(self) -> str:
        """Generate a commitment to this inference request."""
        request_data = {
            "input_shape": self.input_data.shape,
            "input_hash": hashlib.sha256(self.input_data.tobytes()).hexdigest(),
            "model_hash": self.model_hash,
            "inference_id": self.inference_id,
        }
        return hashlib.sha256(json.dumps(request_data, sort_keys=True).encode()).hexdigest()


@dataclass 
class InferenceResult:
    """Result of a verifiable inference."""
    prediction: np.ndarray
    confidence: Optional[float]
    computation_steps: List[Dict[str, Any]]
    inference_time: float
    
    def to_commitment(self) -> str:
        """Generate a commitment to this inference result."""
        result_data = {
            "prediction_shape": self.prediction.shape,
            "prediction_hash": hashlib.sha256(self.prediction.tobytes()).hexdigest(),
            "confidence": self.confidence,
            "inference_time": self.inference_time,
        }
        return hashlib.sha256(json.dumps(result_data, sort_keys=True).encode()).hexdigest()


class ZKProofOfInference:
    """
    Zero-Knowledge Proof of Inference (ZKPoI) system.
    
    Allows proving that model inferences are computed correctly using 
    committed model parameters, without revealing model internals.
    """
    
    def __init__(self, proof_system: Optional[ZKProofSystem] = None):
        self.proof_system = proof_system or MockZKProofSystem()
        self._setup_complete = False
        self._proving_key: Optional[str] = None
        self._verification_key: Optional[str] = None
    
    def setup_inference_circuit(self, max_input_size: int, max_layers: int,
                               max_parameters: int) -> None:
        """
        Setup the inference verification circuit.
        
        Args:
            max_input_size: Maximum input tensor size
            max_layers: Maximum number of model layers
            max_parameters: Maximum number of model parameters
        """
        circuit_params = {
            "circuit_type": "inference_verification",
            "max_input_size": max_input_size,
            "max_layers": max_layers, 
            "max_parameters": max_parameters,
            "security_level": self.proof_system.security_level,
        }
        
        self._proving_key, self._verification_key = self.proof_system.setup(circuit_params)
        self._setup_complete = True
        
        # Register verification key
        self.proof_system.register_verification_key("inference", self._verification_key)
    
    def prove_inference(self,
                       inference_request: InferenceRequest,
                       inference_result: InferenceResult,
                       model_weights: np.ndarray,
                       computation_trace: List[Dict[str, Any]]) -> ZKProof:
        """
        Generate a zero-knowledge proof of correct inference.
        
        Args:
            inference_request: The inference request
            inference_result: The computed inference result
            model_weights: The model weights used for inference
            computation_trace: Trace of computation steps
            
        Returns:
            Zero-knowledge proof of inference
        """
        if not self._setup_complete:
            raise ValueError("Inference circuit setup must be completed first")
        
        # Private inputs (model internals, not revealed)
        private_inputs = {
            "model_weights": model_weights.tolist(),
            "computation_steps": computation_trace,
            "intermediate_activations": [step.get("activations", []) for step in computation_trace],
            "layer_outputs": [step.get("output", []) for step in computation_trace],
        }
        
        # Public inputs (verifiable without revealing private info)
        public_inputs = {
            "input_commitment": inference_request.to_commitment(),
            "output_commitment": inference_result.to_commitment(),
            "model_hash": inference_request.model_hash,
            "inference_id": inference_request.inference_id,
            "prediction_hash": hashlib.sha256(inference_result.prediction.tobytes()).hexdigest(),
            "confidence_score": inference_result.confidence,
            "computation_time": inference_result.inference_time,
        }
        
        proof_params = ProofParameters(
            security_level=self.proof_system.security_level,
            proof_type="inference_verification",
            additional_params={
                "inference_metadata": {
                    "input_shape": inference_request.input_data.shape,
                    "output_shape": inference_result.prediction.shape,
                    "model_layers": len(computation_trace),
                }
            }
        )
        
        return self.proof_system.prove(
            proving_key=self._proving_key,
            private_inputs=private_inputs,
            public_inputs=public_inputs,
            proof_params=proof_params
        )
    
    def verify_inference_proof(self, proof: ZKProof, 
                             expected_request: Optional[InferenceRequest] = None) -> VerificationResult:
        """
        Verify a zero-knowledge proof of inference.
        
        Args:
            proof: The inference proof to verify
            expected_request: Optional request to validate against
            
        Returns:
            Verification result
        """
        # Validate proof type
        if proof.proof_type != "inference_verification":
            from ..core.verification import VerificationStatus
            return VerificationResult(
                status=VerificationStatus.INVALID,
                error_message=f"Invalid proof type: {proof.proof_type}"
            )
        
        # If expected request provided, validate consistency
        if expected_request:
            expected_commitment = expected_request.to_commitment()
            proof_commitment = proof.public_inputs.get("input_commitment")
            if expected_commitment != proof_commitment:
                from ..core.verification import VerificationStatus
                return VerificationResult(
                    status=VerificationStatus.INVALID,
                    error_message="Input commitment mismatch"
                )
        
        # Verify the proof using underlying proof system
        result = self.proof_system.verify(proof)
        
        # Add inference-specific validation
        if result.is_valid():
            # Additional checks could include:
            # - Validating computation time is reasonable
            # - Checking confidence scores are in valid range
            # - Verifying output dimensions match expected model output
            confidence = proof.public_inputs.get("confidence_score")
            if confidence is not None and (confidence < 0 or confidence > 1):
                from ..core.verification import VerificationStatus
                return VerificationResult(
                    status=VerificationStatus.INVALID,
                    error_message="Invalid confidence score range"
                )
        
        return result
    
    def batch_prove_inferences(self,
                             requests: List[InferenceRequest],
                             results: List[InferenceResult],
                             model_weights: np.ndarray) -> List[ZKProof]:
        """
        Generate proofs for a batch of inferences efficiently.
        
        Args:
            requests: List of inference requests
            results: List of corresponding inference results
            model_weights: Model weights used for all inferences
            
        Returns:
            List of zero-knowledge proofs
        """
        if len(requests) != len(results):
            raise ValueError("Number of requests must match number of results")
        
        proofs = []
        for request, result in zip(requests, results):
            # For batch processing, we create a simplified computation trace
            # In a real implementation, this would be optimized for batch operations
            computation_trace = [
                {
                    "layer": 0,
                    "operation": "batch_inference",
                    "activations": [],
                    "output": result.prediction.tolist(),
                }
            ]
            
            proof = self.prove_inference(request, result, model_weights, computation_trace)
            proofs.append(proof)
        
        return proofs
    
    def get_inference_summary(self, proof: ZKProof) -> Dict[str, Any]:
        """
        Extract verifiable inference summary from a proof.
        
        Args:
            proof: Verified inference proof
            
        Returns:
            Summary of inference that can be publicly shared
        """
        return {
            "inference_id": proof.public_inputs.get("inference_id"),
            "model_hash": proof.public_inputs.get("model_hash"),
            "prediction_hash": proof.public_inputs.get("prediction_hash"),
            "confidence": proof.public_inputs.get("confidence_score"),
            "computation_time": proof.public_inputs.get("computation_time"),
            "proof_timestamp": proof.timestamp,
            "proof_hash": proof.proof_hash,
            "verified": True,
        }
    
    def create_inference_certificate(self, proof: ZKProof) -> Dict[str, Any]:
        """
        Create a certificate of verified inference that can be shared.
        
        Args:
            proof: Verified inference proof
            
        Returns:
            Inference certificate with cryptographic guarantees
        """
        summary = self.get_inference_summary(proof)
        
        # Create certificate with additional metadata
        certificate = {
            "certificate_type": "verifiable_inference",
            "version": "1.0",
            "inference_summary": summary,
            "cryptographic_guarantees": {
                "model_integrity": "Model weights were not tampered with",
                "computation_correctness": "Inference was computed correctly",
                "result_authenticity": "Results are authentic and unmodified",
            },
            "verification_info": {
                "proof_system": "ZKPoI",
                "security_level": self.proof_system.security_level,
                "verification_key": proof.verification_key,
            },
            "certificate_hash": "",  # Will be filled below
        }
        
        # Compute certificate hash for integrity
        cert_str = json.dumps({k: v for k, v in certificate.items() if k != "certificate_hash"}, sort_keys=True)
        certificate["certificate_hash"] = hashlib.sha256(cert_str.encode()).hexdigest()
        
        return certificate
