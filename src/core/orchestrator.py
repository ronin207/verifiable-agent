"""
Pipeline orchestrator for managing end-to-end verifiable AI workflows.
"""

from typing import Any, Dict, List, Optional, Tuple, Callable
import json
import time
from dataclasses import dataclass, asdict
from enum import Enum

try:
    from .agent import VerifiableAgent, AgentConfig
    from .verification import VerificationRegistry, VerificationResult, VerificationStatus
    from ..zkp import ZKProof
except ImportError:
    from agent import VerifiableAgent, AgentConfig
    from verification import VerificationRegistry, VerificationResult, VerificationStatus
    from zkp import ZKProof


class PipelineStage(Enum):
    """Stages in the verifiable AI pipeline."""
    DATA_PREPARATION = "data_preparation"
    DATA_VERIFICATION = "data_verification"
    MODEL_TRAINING = "model_training"
    TRAINING_VERIFICATION = "training_verification"
    MODEL_DEPLOYMENT = "model_deployment"
    INFERENCE = "inference"
    INFERENCE_VERIFICATION = "inference_verification"
    AUDIT = "audit"


@dataclass
class PipelineCheckpoint:
    """A checkpoint in the pipeline with verification status."""
    stage: PipelineStage
    timestamp: float
    status: VerificationStatus
    proof_hash: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None
    error_message: Optional[str] = None


@dataclass
class PipelineConfig:
    """Configuration for the pipeline orchestrator."""
    agent_config: AgentConfig
    enable_checkpoints: bool = True
    auto_verify: bool = True
    fail_on_verification_error: bool = True
    checkpoint_storage: str = "memory"  # "memory", "file", "database"
    
    
class PipelineOrchestrator:
    """
    Orchestrates end-to-end verifiable AI pipelines with automatic verification checkpoints.
    """
    
    def __init__(self, config: Optional[PipelineConfig] = None):
        self.config = config or PipelineConfig(AgentConfig())
        self.agent = VerifiableAgent(self.config.agent_config)
        
        # Pipeline state tracking
        self.checkpoints: List[PipelineCheckpoint] = []
        self.current_stage: Optional[PipelineStage] = None
        self.pipeline_id = f"pipeline_{int(time.time() * 1000)}"
        
        # Verification tracking
        self.verification_registry = VerificationRegistry()
        self._stage_handlers: Dict[PipelineStage, Callable] = {}
        
        # Initialize pipeline handlers
        self._initialize_handlers()
    
    def _initialize_handlers(self) -> None:
        """Initialize stage-specific handlers."""
        self._stage_handlers = {
            PipelineStage.DATA_PREPARATION: self._handle_data_preparation,
            PipelineStage.DATA_VERIFICATION: self._handle_data_verification,
            PipelineStage.MODEL_TRAINING: self._handle_model_training,
            PipelineStage.TRAINING_VERIFICATION: self._handle_training_verification,
            PipelineStage.MODEL_DEPLOYMENT: self._handle_model_deployment,
            PipelineStage.INFERENCE: self._handle_inference,
            PipelineStage.INFERENCE_VERIFICATION: self._handle_inference_verification,
            PipelineStage.AUDIT: self._handle_audit,
        }
    
    def initialize_pipeline(self) -> None:
        """Initialize the verifiable pipeline."""
        self.agent.initialize()
        self._create_checkpoint(
            PipelineStage.DATA_PREPARATION,
            VerificationStatus.PENDING,
            metadata={"pipeline_id": self.pipeline_id}
        )
    
    def run_full_pipeline(self,
                         training_data: Any,
                         training_labels: Any,
                         algorithm: str,
                         hyperparameters: Dict[str, Any],
                         test_inputs: Optional[List[Any]] = None) -> Dict[str, Any]:
        """
        Run the complete verifiable AI pipeline.
        
        Args:
            training_data: Training dataset
            training_labels: Training labels
            algorithm: Training algorithm
            hyperparameters: Training hyperparameters
            test_inputs: Optional test inputs for inference
            
        Returns:
            Complete pipeline results with verification proofs
        """
        pipeline_results = {
            "pipeline_id": self.pipeline_id,
            "stages_completed": [],
            "verification_proofs": {},
            "final_status": "pending",
        }
        
        try:
            # Stage 1: Data Preparation
            self._execute_stage(PipelineStage.DATA_PREPARATION, {
                "training_data": training_data,
                "training_labels": training_labels,
            })
            
            # Stage 2: Data Verification
            data_proof = self._execute_stage(PipelineStage.DATA_VERIFICATION, {
                "training_data": training_data,
                "training_labels": training_labels,
            })
            if data_proof:
                pipeline_results["verification_proofs"]["data"] = data_proof
            
            # Stage 3: Model Training
            training_results = self._execute_stage(PipelineStage.MODEL_TRAINING, {
                "training_data": training_data,
                "training_labels": training_labels,
                "algorithm": algorithm,
                "hyperparameters": hyperparameters,
            })
            
            model_weights = training_results["model_weights"]
            pipeline_results["model_hash"] = training_results["model_hash"]
            
            # Stage 4: Training Verification
            training_proof = self._execute_stage(PipelineStage.TRAINING_VERIFICATION, {
                "training_results": training_results,
            })
            if training_proof:
                pipeline_results["verification_proofs"]["training"] = training_proof
            
            # Stage 5: Model Deployment
            deployment_info = self._execute_stage(PipelineStage.MODEL_DEPLOYMENT, {
                "model_weights": model_weights,
                "training_proof": training_proof,
            })
            pipeline_results["deployment_info"] = deployment_info
            
            # Stage 6 & 7: Inference and Verification (if test inputs provided)
            if test_inputs:
                inference_results = []
                for i, test_input in enumerate(test_inputs):
                    # Stage 6: Inference
                    inference_result = self._execute_stage(PipelineStage.INFERENCE, {
                        "model_weights": model_weights,
                        "input_data": test_input,
                        "inference_id": f"test_{i}",
                    })
                    
                    # Stage 7: Inference Verification
                    inference_proof = self._execute_stage(PipelineStage.INFERENCE_VERIFICATION, {
                        "inference_result": inference_result,
                    })
                    
                    inference_results.append({
                        "input_index": i,
                        "prediction": inference_result["prediction"],
                        "proof": inference_proof,
                    })
                
                pipeline_results["inference_results"] = inference_results
                pipeline_results["verification_proofs"]["inferences"] = [
                    result["proof"] for result in inference_results
                ]
            
            # Stage 8: Audit
            audit_report = self._execute_stage(PipelineStage.AUDIT, {
                "pipeline_results": pipeline_results,
            })
            pipeline_results["audit_report"] = audit_report
            
            pipeline_results["final_status"] = "completed"
            pipeline_results["stages_completed"] = [cp.stage.value for cp in self.checkpoints]
            
        except Exception as e:
            pipeline_results["final_status"] = "failed"
            pipeline_results["error"] = str(e)
            self._create_checkpoint(
                self.current_stage or PipelineStage.DATA_PREPARATION,
                VerificationStatus.FAILED,
                error_message=str(e)
            )
            
            if self.config.fail_on_verification_error:
                raise
        
        return pipeline_results
    
    def _execute_stage(self, stage: PipelineStage, inputs: Dict[str, Any]) -> Any:
        """Execute a pipeline stage with verification."""
        self.current_stage = stage
        
        # Get stage handler
        handler = self._stage_handlers.get(stage)
        if not handler:
            raise ValueError(f"No handler found for stage: {stage}")
        
        try:
            # Execute stage
            result = handler(inputs)
            
            # Create success checkpoint
            proof_hash = None
            if isinstance(result, dict) and "proof" in result:
                proof_hash = result["proof"].proof_hash if result["proof"] else None
            elif hasattr(result, "proof_hash"):
                proof_hash = result.proof_hash
            
            self._create_checkpoint(
                stage,
                VerificationStatus.VERIFIED,
                proof_hash=proof_hash,
                metadata={"execution_time": time.time()}
            )
            
            return result
            
        except Exception as e:
            # Create failure checkpoint
            self._create_checkpoint(
                stage,
                VerificationStatus.FAILED,
                error_message=str(e)
            )
            raise
    
    def _create_checkpoint(self,
                          stage: PipelineStage,
                          status: VerificationStatus,
                          proof_hash: Optional[str] = None,
                          metadata: Optional[Dict[str, Any]] = None,
                          error_message: Optional[str] = None) -> None:
        """Create a pipeline checkpoint."""
        checkpoint = PipelineCheckpoint(
            stage=stage,
            timestamp=time.time(),
            status=status,
            proof_hash=proof_hash,
            metadata=metadata,
            error_message=error_message
        )
        
        self.checkpoints.append(checkpoint)
        
        if self.config.checkpoint_storage == "file":
            self._save_checkpoint_to_file(checkpoint)
    
    def _save_checkpoint_to_file(self, checkpoint: PipelineCheckpoint) -> None:
        """Save checkpoint to file."""
        filename = f"checkpoint_{self.pipeline_id}_{checkpoint.stage.value}.json"
        with open(filename, "w") as f:
            json.dump(asdict(checkpoint), f, indent=2, default=str)
    
    # Stage handlers
    def _handle_data_preparation(self, inputs: Dict[str, Any]) -> Dict[str, Any]:
        """Handle data preparation stage."""
        return {
            "status": "data_prepared",
            "data_shape": inputs["training_data"].shape if hasattr(inputs["training_data"], "shape") else None,
        }
    
    def _handle_data_verification(self, inputs: Dict[str, Any]) -> Optional[ZKProof]:
        """Handle data verification stage."""
        # Would implement actual data verification logic here
        return None
    
    def _handle_model_training(self, inputs: Dict[str, Any]) -> Dict[str, Any]:
        """Handle model training stage."""
        model_weights, training_proof, data_proof = self.agent.verify_and_train_model(
            training_data=inputs["training_data"],
            labels=inputs["training_labels"],
            algorithm=inputs["algorithm"],
            hyperparameters=inputs["hyperparameters"]
        )
        
        return {
            "model_weights": model_weights,
            "model_hash": self.agent._compute_model_hash(model_weights),
            "training_proof": training_proof,
            "data_proof": data_proof,
        }
    
    def _handle_training_verification(self, inputs: Dict[str, Any]) -> Optional[ZKProof]:
        """Handle training verification stage."""
        return inputs["training_results"].get("training_proof")
    
    def _handle_model_deployment(self, inputs: Dict[str, Any]) -> Dict[str, Any]:
        """Handle model deployment stage."""
        return {
            "deployment_status": "deployed",
            "model_endpoint": f"verifiable_model_{self.pipeline_id}",
            "verification_required": True,
        }
    
    def _handle_inference(self, inputs: Dict[str, Any]) -> Dict[str, Any]:
        """Handle inference stage."""
        prediction, inference_proof = self.agent.verify_and_infer(
            model_weights=inputs["model_weights"],
            input_data=inputs["input_data"],
            inference_id=inputs.get("inference_id")
        )
        
        return {
            "prediction": prediction,
            "inference_proof": inference_proof,
        }
    
    def _handle_inference_verification(self, inputs: Dict[str, Any]) -> Optional[ZKProof]:
        """Handle inference verification stage."""
        return inputs["inference_result"].get("inference_proof")
    
    def _handle_audit(self, inputs: Dict[str, Any]) -> Dict[str, Any]:
        """Handle audit stage."""
        return {
            "audit_status": "completed",
            "verification_chain_valid": self.verification_registry.verify_chain_integrity(),
            "total_proofs": len(inputs["pipeline_results"]["verification_proofs"]),
            "checkpoints": [asdict(cp) for cp in self.checkpoints],
            "agent_summary": self.agent.get_verification_summary(),
        }
    
    def get_pipeline_status(self) -> Dict[str, Any]:
        """Get current pipeline status."""
        return {
            "pipeline_id": self.pipeline_id,
            "current_stage": self.current_stage.value if self.current_stage else None,
            "checkpoints": [asdict(cp) for cp in self.checkpoints],
            "verification_chain_valid": self.verification_registry.verify_chain_integrity(),
        }
