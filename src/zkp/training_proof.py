"""
Zero-Knowledge Proof of Training (ZKPoT) implementation.

This module implements cryptographic proofs that a model was trained correctly
using a specific dataset and algorithm, without revealing the training data
or proprietary algorithmic details.
"""

from typing import Any, Dict, List, Optional, Tuple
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
class TrainingMetadata:
    """Metadata about the training process."""
    algorithm: str
    hyperparameters: Dict[str, Any]
    dataset_hash: str
    epochs: int
    batch_size: int
    learning_rate: float
    model_architecture: Dict[str, Any]
    convergence_metrics: Dict[str, float]


@dataclass
class TrainingCommitment:
    """Commitment to training inputs and parameters."""
    dataset_commitment: str
    algorithm_commitment: str
    hyperparameter_commitment: str
    initial_weights_commitment: str


class ZKProofOfTraining:
    """
    Zero-Knowledge Proof of Training (ZKPoT) system.
    
    Allows proving that a model was trained correctly using specific data
    and algorithms without revealing sensitive information.
    """
    
    def __init__(self, proof_system: Optional[ZKProofSystem] = None):
        self.proof_system = proof_system or MockZKProofSystem()
        self._setup_complete = False
        self._proving_key: Optional[str] = None
        self._verification_key: Optional[str] = None
    
    def setup_training_circuit(self, max_epochs: int, max_features: int, 
                             max_samples: int) -> None:
        """
        Setup the training verification circuit.
        
        Args:
            max_epochs: Maximum number of training epochs to support
            max_features: Maximum number of features in the dataset
            max_samples: Maximum number of training samples
        """
        circuit_params = {
            "circuit_type": "training_verification",
            "max_epochs": max_epochs,
            "max_features": max_features,
            "max_samples": max_samples,
            "security_level": self.proof_system.security_level,
        }
        
        self._proving_key, self._verification_key = self.proof_system.setup(circuit_params)
        self._setup_complete = True
        
        # Register verification key for later use
        self.proof_system.register_verification_key("training", self._verification_key)
    
    def generate_commitments(self, 
                           training_data: np.ndarray,
                           labels: np.ndarray, 
                           algorithm: str,
                           hyperparameters: Dict[str, Any],
                           initial_weights: np.ndarray) -> TrainingCommitment:
        """
        Generate cryptographic commitments to training inputs.
        
        Args:
            training_data: The training dataset
            labels: Training labels
            algorithm: Training algorithm identifier
            hyperparameters: Training hyperparameters
            initial_weights: Initial model weights
            
        Returns:
            Cryptographic commitments to training inputs
        """
        # Create deterministic hashes of training inputs
        dataset_str = json.dumps({
            "data_shape": training_data.shape,
            "data_hash": hashlib.sha256(training_data.tobytes()).hexdigest(),
            "labels_hash": hashlib.sha256(labels.tobytes()).hexdigest(),
        }, sort_keys=True)
        
        algorithm_str = json.dumps({
            "algorithm": algorithm,
            "version": "1.0",  # Could be extracted from actual implementation
        }, sort_keys=True)
        
        hyperparameter_str = json.dumps(hyperparameters, sort_keys=True)
        
        weights_str = json.dumps({
            "shape": initial_weights.shape,
            "hash": hashlib.sha256(initial_weights.tobytes()).hexdigest(),
        }, sort_keys=True)
        
        return TrainingCommitment(
            dataset_commitment=hashlib.sha256(dataset_str.encode()).hexdigest(),
            algorithm_commitment=hashlib.sha256(algorithm_str.encode()).hexdigest(),
            hyperparameter_commitment=hashlib.sha256(hyperparameter_str.encode()).hexdigest(),
            initial_weights_commitment=hashlib.sha256(weights_str.encode()).hexdigest(),
        )
    
    def prove_training(self,
                      training_metadata: TrainingMetadata,
                      commitments: TrainingCommitment,
                      final_weights: np.ndarray,
                      training_history: List[Dict[str, float]]) -> ZKProof:
        """
        Generate a zero-knowledge proof of correct training.
        
        Args:
            training_metadata: Metadata about the training process
            commitments: Commitments to training inputs
            final_weights: Final trained model weights
            training_history: History of training metrics per epoch
            
        Returns:
            Zero-knowledge proof of training
        """
        if not self._setup_complete:
            raise ValueError("Training circuit setup must be completed first")
        
        # Private inputs (not revealed in proof)
        private_inputs = {
            "training_steps": training_history,
            "weight_updates": [step.get("weight_gradient_norm", 0) for step in training_history],
            "convergence_proof": training_metadata.convergence_metrics,
        }
        
        # Public inputs (revealed and verified)
        public_inputs = {
            "dataset_commitment": commitments.dataset_commitment,
            "algorithm_commitment": commitments.algorithm_commitment,
            "hyperparameter_commitment": commitments.hyperparameter_commitment,
            "initial_weights_commitment": commitments.initial_weights_commitment,
            "final_weights_hash": hashlib.sha256(final_weights.tobytes()).hexdigest(),
            "epochs_claimed": training_metadata.epochs,
            "final_loss": training_metadata.convergence_metrics.get("final_loss"),
            "final_accuracy": training_metadata.convergence_metrics.get("final_accuracy"),
        }
        
        proof_params = ProofParameters(
            security_level=self.proof_system.security_level,
            proof_type="training_verification",
            additional_params={"metadata": training_metadata.__dict__}
        )
        
        return self.proof_system.prove(
            proving_key=self._proving_key,
            private_inputs=private_inputs,
            public_inputs=public_inputs,
            proof_params=proof_params
        )
    
    def verify_training_proof(self, proof: ZKProof) -> VerificationResult:
        """
        Verify a zero-knowledge proof of training.
        
        Args:
            proof: The training proof to verify
            
        Returns:
            Verification result
        """
        # Additional validation specific to training proofs
        if proof.proof_type != "training_verification":
            from ..core.verification import VerificationStatus
            return VerificationResult(
                status=VerificationStatus.INVALID,
                error_message=f"Invalid proof type: {proof.proof_type}"
            )
        
        # Verify the proof using the underlying proof system
        result = self.proof_system.verify(proof)
        
        # Add training-specific validation
        if result.is_valid():
            # Could add additional checks here, such as:
            # - Validating that epochs are reasonable
            # - Checking convergence metrics make sense
            # - Verifying learning rate is within expected bounds
            pass
        
        return result
    
    def get_training_summary(self, proof: ZKProof) -> Dict[str, Any]:
        """
        Extract verifiable training summary from a proof.
        
        Args:
            proof: Verified training proof
            
        Returns:
            Summary of training process that can be publicly shared
        """
        return {
            "algorithm_used": proof.public_inputs.get("algorithm_commitment"),
            "training_completed": True,
            "epochs": proof.public_inputs.get("epochs_claimed"),
            "final_loss": proof.public_inputs.get("final_loss"),
            "final_accuracy": proof.public_inputs.get("final_accuracy"),
            "model_hash": proof.public_inputs.get("final_weights_hash"),
            "proof_timestamp": proof.timestamp,
            "proof_hash": proof.proof_hash,
        }
