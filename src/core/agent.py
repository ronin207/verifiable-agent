"""
Main VerifiableAgent class that orchestrates the entire verifiable AI pipeline.
"""

from typing import Any, Dict, List, Optional, Tuple, Union
import numpy as np
import time
import logging
from dataclasses import dataclass

try:
    from ..zkp import ZKProofOfTraining, ZKProofOfInference, DataProvenanceProof, ZKProof
    from ..zkp.proof_system import ZKProofSystem, MockZKProofSystem
    from ..zkp.training_proof import TrainingMetadata, TrainingCommitment
    from ..zkp.inference_proof import InferenceRequest, InferenceResult
    from ..zkp.data_proof import DataLineage, DataSource, DataTransformation
    from .verification import VerificationRegistry, VerificationResult, VerificationStatus
except ImportError:
    from zkp import ZKProofOfTraining, ZKProofOfInference, DataProvenanceProof, ZKProof
    from zkp.proof_system import ZKProofSystem, MockZKProofSystem
    from zkp.training_proof import TrainingMetadata, TrainingCommitment
    from zkp.inference_proof import InferenceRequest, InferenceResult
    from zkp.data_proof import DataLineage, DataSource, DataTransformation
    from verification import VerificationRegistry, VerificationResult, VerificationStatus


@dataclass
class AgentConfig:
    """Configuration for the verifiable agent."""
    security_level: int = 128
    enable_training_verification: bool = True
    enable_inference_verification: bool = True
    enable_data_provenance: bool = True
    proof_system_type: str = "mock"  # "mock", "plonky2", "bellman", etc.
    max_epochs: int = 1000
    max_features: int = 10000
    max_samples: int = 1000000
    max_input_size: int = 1000
    max_layers: int = 100
    max_parameters: int = 10000000


class VerifiableAgent:
    """
    Main verifiable agent that coordinates cryptographically verifiable AI operations.
    
    This agent provides end-to-end verification of:
    - Data provenance and integrity
    - Model training correctness  
    - Inference computation correctness
    """
    
    def __init__(self, config: Optional[AgentConfig] = None, 
                 proof_system: Optional[ZKProofSystem] = None):
        self.config = config or AgentConfig()
        self.proof_system = proof_system or MockZKProofSystem(self.config.security_level)
        
        # Initialize verification components
        self.training_verifier = ZKProofOfTraining(self.proof_system) if self.config.enable_training_verification else None
        self.inference_verifier = ZKProofOfInference(self.proof_system) if self.config.enable_inference_verification else None
        self.data_verifier = DataProvenanceProof(self.proof_system) if self.config.enable_data_provenance else None
        
        # Verification registry to track all proofs
        self.verification_registry = VerificationRegistry()
        
        # Setup logger
        self.logger = logging.getLogger(__name__)
        
        # Track agent state
        self._initialized = False
        self._model_hash: Optional[str] = None
        self._training_proof: Optional[ZKProof] = None
    
    def initialize(self) -> None:
        """Initialize the verifiable agent and setup all verification circuits."""
        self.logger.info("Initializing verifiable agent...")
        
        try:
            # Setup training verification circuit
            if self.training_verifier:
                self.training_verifier.setup_training_circuit(
                    max_epochs=self.config.max_epochs,
                    max_features=self.config.max_features,
                    max_samples=self.config.max_samples
                )
                self.logger.info("Training verification circuit initialized")
            
            # Setup inference verification circuit
            if self.inference_verifier:
                self.inference_verifier.setup_inference_circuit(
                    max_input_size=self.config.max_input_size,
                    max_layers=self.config.max_layers,
                    max_parameters=self.config.max_parameters
                )
                self.logger.info("Inference verification circuit initialized")
            
            # Setup data provenance circuit
            if self.data_verifier:
                self.data_verifier.setup_provenance_circuit(
                    max_sources=10,
                    max_transformations=20,
                    max_data_size=self.config.max_samples
                )
                self.logger.info("Data provenance circuit initialized")
            
            self._initialized = True
            self.logger.info("Verifiable agent initialization complete")
            
        except Exception as e:
            self.logger.error(f"Failed to initialize verifiable agent: {e}")
            raise
    
    def verify_and_train_model(self,
                              training_data: np.ndarray,
                              labels: np.ndarray,
                              algorithm: str,
                              hyperparameters: Dict[str, Any],
                              data_lineage: Optional[DataLineage] = None) -> Tuple[np.ndarray, ZKProof, Optional[ZKProof]]:
        """
        Train a model with cryptographic verification of the training process.
        
        Args:
            training_data: Training dataset
            labels: Training labels
            algorithm: Training algorithm identifier
            hyperparameters: Training hyperparameters
            data_lineage: Optional data lineage for provenance verification
            
        Returns:
            Tuple of (trained_model_weights, training_proof, data_proof)
        """
        if not self._initialized:
            raise ValueError("Agent must be initialized before training")
        
        self.logger.info("Starting verifiable model training...")
        
        # Verify data provenance if requested
        data_proof = None
        if data_lineage and self.data_verifier:
            self.logger.info("Verifying data provenance...")
            data_proof = self.data_verifier.prove_data_lineage(training_data, data_lineage)
            data_result = self.data_verifier.verify_data_proof(data_proof)
            
            if not data_result.is_valid():
                raise ValueError(f"Data provenance verification failed: {data_result.error_message}")
            
            self.verification_registry.register_result("data_provenance", data_result)
            self.logger.info("Data provenance verified successfully")
        
        # Simulate model training (in practice, this would call actual ML training)
        self.logger.info("Training model...")
        start_time = time.time()
        
        # Mock training process - replace with actual training
        initial_weights = np.random.randn(training_data.shape[1], 1) * 0.01
        trained_weights = self._mock_training(training_data, labels, initial_weights, hyperparameters)
        
        training_time = time.time() - start_time
        
        # Create training metadata
        training_metadata = TrainingMetadata(
            algorithm=algorithm,
            hyperparameters=hyperparameters,
            dataset_hash=self._compute_data_hash(training_data, labels),
            epochs=hyperparameters.get("epochs", 10),
            batch_size=hyperparameters.get("batch_size", 32),
            learning_rate=hyperparameters.get("learning_rate", 0.01),
            model_architecture={"type": "linear", "input_dim": training_data.shape[1], "output_dim": 1},
            convergence_metrics={"final_loss": 0.1, "final_accuracy": 0.85, "training_time": training_time}
        )
        
        # Generate training commitments
        if self.training_verifier:
            commitments = self.training_verifier.generate_commitments(
                training_data, labels, algorithm, hyperparameters, initial_weights
            )
            
            # Create mock training history
            training_history = [
                {"epoch": i, "loss": 0.5 * np.exp(-i * 0.1), "accuracy": 0.5 + 0.4 * (1 - np.exp(-i * 0.1))}
                for i in range(training_metadata.epochs)
            ]
            
            # Generate training proof
            self.logger.info("Generating training proof...")
            training_proof = self.training_verifier.prove_training(
                training_metadata, commitments, trained_weights, training_history
            )
            
            # Verify the proof
            training_result = self.training_verifier.verify_training_proof(training_proof)
            if not training_result.is_valid():
                raise ValueError(f"Training verification failed: {training_result.error_message}")
            
            self.verification_registry.register_result("training", training_result)
            self._training_proof = training_proof
            self._model_hash = self._compute_model_hash(trained_weights)
            
            self.logger.info("Training verification successful")
        else:
            training_proof = None
        
        return trained_weights, training_proof, data_proof
    
    def verify_and_infer(self,
                        model_weights: np.ndarray,
                        input_data: np.ndarray,
                        inference_id: Optional[str] = None) -> Tuple[np.ndarray, ZKProof]:
        """
        Perform inference with cryptographic verification.
        
        Args:
            model_weights: Trained model weights
            input_data: Input data for inference
            inference_id: Optional inference identifier
            
        Returns:
            Tuple of (prediction, inference_proof)
        """
        if not self._initialized:
            raise ValueError("Agent must be initialized before inference")
        
        if not self.inference_verifier:
            raise ValueError("Inference verification not enabled")
        
        self.logger.info("Starting verifiable inference...")
        
        # Generate inference ID if not provided
        if inference_id is None:
            inference_id = f"inference_{int(time.time() * 1000)}"
        
        # Compute model hash
        model_hash = self._compute_model_hash(model_weights)
        
        # Create inference request
        inference_request = InferenceRequest(
            input_data=input_data,
            model_hash=model_hash,
            inference_id=inference_id,
            timestamp=time.time()
        )
        
        # Perform inference computation
        start_time = time.time()
        prediction = self._mock_inference(model_weights, input_data)
        inference_time = time.time() - start_time
        
        # Create inference result
        inference_result = InferenceResult(
            prediction=prediction,
            confidence=0.85,  # Mock confidence score
            computation_steps=[],  # Would contain actual computation trace
            inference_time=inference_time
        )
        
        # Create computation trace (simplified for mock)
        computation_trace = [
            {
                "layer": 0,
                "operation": "linear_transformation",
                "input_shape": input_data.shape,
                "output_shape": prediction.shape,
                "activations": [],
                "output": prediction.tolist(),
            }
        ]
        
        # Generate inference proof
        self.logger.info("Generating inference proof...")
        inference_proof = self.inference_verifier.prove_inference(
            inference_request, inference_result, model_weights, computation_trace
        )
        
        # Verify the proof
        inference_result_verification = self.inference_verifier.verify_inference_proof(
            inference_proof, inference_request
        )
        
        if not inference_result_verification.is_valid():
            raise ValueError(f"Inference verification failed: {inference_result_verification.error_message}")
        
        self.verification_registry.register_result(f"inference_{inference_id}", inference_result_verification)
        self.logger.info("Inference verification successful")
        
        return prediction, inference_proof
    
    def get_verification_summary(self) -> Dict[str, Any]:
        """Get a summary of all verification results."""
        return {
            "agent_initialized": self._initialized,
            "model_hash": self._model_hash,
            "verification_chain": self.verification_registry.get_proof_chain(),
            "chain_integrity": self.verification_registry.verify_chain_integrity(),
            "verification_count": len(self.verification_registry._results),
            "config": self.config.__dict__,
        }
    
    def export_certificates(self) -> Dict[str, Any]:
        """Export all verification certificates."""
        certificates = {}
        
        if self._training_proof and self.training_verifier:
            certificates["training"] = self.training_verifier.get_training_summary(self._training_proof)
        
        # Could add inference certificates, data certificates, etc.
        
        return certificates
    
    def _mock_training(self, X: np.ndarray, y: np.ndarray, 
                      initial_weights: np.ndarray, hyperparameters: Dict[str, Any]) -> np.ndarray:
        """Mock training function - replace with actual ML training."""
        # Simple linear regression for demonstration
        epochs = hyperparameters.get("epochs", 10)
        learning_rate = hyperparameters.get("learning_rate", 0.01)
        
        weights = initial_weights.copy()
        for _ in range(epochs):
            # Simple gradient descent step
            predictions = X @ weights
            error = predictions.flatten() - y.flatten()
            gradient = X.T @ error / len(y)
            weights -= learning_rate * gradient.reshape(-1, 1)
        
        return weights
    
    def _mock_inference(self, weights: np.ndarray, input_data: np.ndarray) -> np.ndarray:
        """Mock inference function - replace with actual model inference."""
        return input_data @ weights
    
    def _compute_data_hash(self, data: np.ndarray, labels: np.ndarray) -> str:
        """Compute hash of training data."""
        import hashlib
        combined = np.concatenate([data.flatten(), labels.flatten()])
        return hashlib.sha256(combined.tobytes()).hexdigest()
    
    def _compute_model_hash(self, weights: np.ndarray) -> str:
        """Compute hash of model weights."""
        import hashlib
        return hashlib.sha256(weights.tobytes()).hexdigest()
