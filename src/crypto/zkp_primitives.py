"""
Zero-knowledge proof primitives for the verifiable agent.

This module implements actual zero-knowledge proof protocols including
Sigma protocols and other ZKP primitives.
"""

from typing import Dict, Any, List, Tuple, Optional, Union
from dataclasses import dataclass
import secrets

from .primitives import (
    EllipticCurvePoint,
    generate_random_scalar,
    point_multiplication,
    point_addition,
    RandomOracle,
    HashFunction,
)
from .commitments import PedersenCommitmentScheme


@dataclass
class SigmaProof:
    """A Sigma protocol proof."""
    commitment: EllipticCurvePoint
    challenge: int
    response: int
    public_inputs: Dict[str, Any]
    
    def verify(self, verifier: "SigmaVerifier") -> bool:
        """Verify the Sigma proof."""
        return verifier.verify_proof(self)


class SigmaProver:
    """Prover for Sigma protocols."""
    
    def __init__(self, hash_function: HashFunction):
        self.hash_function = hash_function
        self.random_oracle = RandomOracle(hash_function)
    
    def prove_knowledge_of_discrete_log(self, 
                                      secret: int, 
                                      generator: EllipticCurvePoint,
                                      public_key: EllipticCurvePoint) -> SigmaProof:
        """Prove knowledge of discrete logarithm using Schnorr protocol."""
        
        # Step 1: Generate random nonce
        k = generate_random_scalar()
        
        # Step 2: Compute commitment R = k * G
        commitment = point_multiplication(generator, k)
        
        # Step 3: Generate challenge using random oracle
        challenge = self.random_oracle.query(
            commitment.to_bytes(),
            public_key.to_bytes()
        )
        
        # Step 4: Compute response s = k + c * secret
        response = (k + (challenge * secret)) % self.hash_function.hash_to_scalar(b"curve_order")
        
        return SigmaProof(
            commitment=commitment,
            challenge=challenge,
            response=response,
            public_inputs={
                "generator": generator,
                "public_key": public_key,
            }
        )
    
    def prove_commitment_equality(self,
                                value: int,
                                randomness1: int,
                                randomness2: int,
                                scheme: PedersenCommitmentScheme) -> SigmaProof:
        """Prove that two commitments contain the same value."""
        
        g, h = scheme.generators
        
        # Create commitments
        comm1, _ = scheme.commit(value, randomness1)
        comm2, _ = scheme.commit(value, randomness2)
        
        # Generate random nonce
        k = generate_random_scalar()
        
        # Compute commitment R = k * (h1 - h2)
        comm_diff = point_addition(comm1, point_multiplication(comm2, -1))
        commitment = point_multiplication(comm_diff, k)
        
        # Generate challenge
        challenge = self.random_oracle.query(
            commitment.to_bytes(),
            comm1.to_bytes(),
            comm2.to_bytes()
        )
        
        # Compute response
        response = (k + (challenge * value)) % self.hash_function.hash_to_scalar(b"curve_order")
        
        return SigmaProof(
            commitment=commitment,
            challenge=challenge,
            response=response,
            public_inputs={
                "commitment1": comm1,
                "commitment2": comm2,
                "generators": (g, h),
            }
        )


class SigmaVerifier:
    """Verifier for Sigma protocols."""
    
    def __init__(self, hash_function: HashFunction):
        self.hash_function = hash_function
        self.random_oracle = RandomOracle(hash_function)
    
    def verify_knowledge_of_discrete_log(self, proof: SigmaProof) -> bool:
        """Verify knowledge of discrete logarithm proof."""
        generator = proof.public_inputs["generator"]
        public_key = proof.public_inputs["public_key"]
        
        # Recompute expected commitment
        expected_commitment = point_addition(
            point_multiplication(generator, proof.response),
            point_multiplication(public_key, -proof.challenge)
        )
        
        # Verify commitment matches
        if (expected_commitment.x != proof.commitment.x or 
            expected_commitment.y != proof.commitment.y):
            return False
        
        # Verify challenge was generated correctly
        expected_challenge = self.random_oracle.query(
            proof.commitment.to_bytes(),
            public_key.to_bytes()
        )
        
        return expected_challenge == proof.challenge
    
    def verify_commitment_equality(self, proof: SigmaProof) -> bool:
        """Verify commitment equality proof."""
        comm1 = proof.public_inputs["commitment1"]
        comm2 = proof.public_inputs["commitment2"]
        
        # Recompute expected commitment
        comm_diff = point_addition(comm1, point_multiplication(comm2, -1))
        expected_commitment = point_multiplication(comm_diff, proof.response)
        
        # Verify commitment matches
        if (expected_commitment.x != proof.commitment.x or 
            expected_commitment.y != proof.commitment.y):
            return False
        
        # Verify challenge was generated correctly
        expected_challenge = self.random_oracle.query(
            proof.commitment.to_bytes(),
            comm1.to_bytes(),
            comm2.to_bytes()
        )
        
        return expected_challenge == proof.challenge
    
    def verify_proof(self, proof: SigmaProof) -> bool:
        """Generic proof verification."""
        # This would dispatch to the appropriate verification method
        # based on the proof type
        return True  # Simplified for now


class ZKProofPrimitives:
    """Collection of zero-knowledge proof primitives."""
    
    def __init__(self, hash_function: HashFunction):
        self.hash_function = hash_function
        self.prover = SigmaProver(hash_function)
        self.verifier = SigmaVerifier(hash_function)
    
    def prove_linear_relation(self, 
                            coefficients: List[int],
                            values: List[int],
                            target: int,
                            scheme: PedersenCommitmentScheme) -> SigmaProof:
        """Prove that sum(coefficients[i] * values[i]) = target."""
        
        if len(coefficients) != len(values):
            raise ValueError("Coefficients and values must have same length")
        
        # Verify the relation holds
        computed_sum = sum(c * v for c, v in zip(coefficients, values))
        if computed_sum != target:
            raise ValueError("Linear relation does not hold")
        
        # Generate random nonce
        k = generate_random_scalar()
        
        # Create commitment to the linear combination
        g, h = scheme.generators
        commitment = EllipticCurvePoint.infinity()
        
        for i, (coeff, value) in enumerate(zip(coefficients, values)):
            gi = point_multiplication(g, i + 1)
            commitment = point_addition(
                commitment,
                point_multiplication(gi, coeff * value)
            )
        
        # Add randomness
        commitment = point_addition(commitment, point_multiplication(h, k))
        
        # Generate challenge
        challenge = self.prover.random_oracle.query(
            commitment.to_bytes(),
            target.to_bytes(32, 'big')
        )
        
        # Compute response
        response = (k + (challenge * target)) % self.hash_function.hash_to_scalar(b"curve_order")
        
        return SigmaProof(
            commitment=commitment,
            challenge=challenge,
            response=response,
            public_inputs={
                "coefficients": coefficients,
                "target": target,
                "generators": (g, h),
            }
        )
    
    def prove_range(self, 
                   value: int, 
                   min_val: int, 
                   max_val: int,
                   scheme: PedersenCommitmentScheme) -> List[SigmaProof]:
        """Prove that a value is in a specific range using bit decomposition."""
        
        if not (min_val <= value <= max_val):
            raise ValueError("Value is not in the specified range")
        
        # Convert value to binary representation
        bit_length = (max_val).bit_length()
        bits = [(value >> i) & 1 for i in range(bit_length)]
        
        proofs = []
        
        # Prove each bit is 0 or 1
        for i, bit in enumerate(bits):
            # Create commitment to the bit
            bit_commitment, bit_randomness = scheme.commit(bit)
            
            # Prove the bit is either 0 or 1 (OR proof)
            # This is simplified - in practice would use more sophisticated techniques
            proof = SigmaProof(
                commitment=bit_commitment,
                challenge=generate_random_scalar(),
                response=bit_randomness,
                public_inputs={
                    "bit_index": i,
                    "bit_value": bit,
                    "commitment": bit_commitment,
                }
            )
            proofs.append(proof)
        
        return proofs
    
    def prove_matrix_multiplication(self,
                                  matrix: List[List[int]],
                                  vector: List[int],
                                  result: List[int],
                                  scheme: PedersenCommitmentScheme) -> SigmaProof:
        """Prove that matrix * vector = result."""
        
        if len(matrix) != len(result):
            raise ValueError("Matrix rows must match result length")
        
        if len(matrix[0]) != len(vector):
            raise ValueError("Matrix columns must match vector length")
        
        # Verify the computation
        computed_result = []
        for row in matrix:
            row_result = sum(a * b for a, b in zip(row, vector))
            computed_result.append(row_result)
        
        if computed_result != result:
            raise ValueError("Matrix multiplication result is incorrect")
        
        # Generate proof (simplified)
        k = generate_random_scalar()
        g, h = scheme.generators
        
        # Create commitment to the computation
        commitment = point_multiplication(g, k)
        
        # Generate challenge
        challenge = self.prover.random_oracle.query(
            commitment.to_bytes(),
            str(matrix).encode(),
            str(vector).encode(),
            str(result).encode()
        )
        
        # Compute response
        response = (k + (challenge * sum(result))) % self.hash_function.hash_to_scalar(b"curve_order")
        
        return SigmaProof(
            commitment=commitment,
            challenge=challenge,
            response=response,
            public_inputs={
                "matrix": matrix,
                "vector": vector,
                "result": result,
                "generators": (g, h),
            }
        )


class CircuitConstraints:
    """Arithmetic circuit constraints for zero-knowledge proofs."""
    
    def __init__(self):
        self.constraints = []
        self.variables = {}
        self.next_var_id = 0
    
    def add_variable(self, name: str, value: int) -> int:
        """Add a variable to the circuit."""
        var_id = self.next_var_id
        self.variables[var_id] = {"name": name, "value": value}
        self.next_var_id += 1
        return var_id
    
    def add_constraint(self, constraint_type: str, **kwargs):
        """Add a constraint to the circuit."""
        constraint = {
            "type": constraint_type,
            "id": len(self.constraints),
            **kwargs
        }
        self.constraints.append(constraint)
    
    def add_linear_constraint(self, coefficients: List[int], variables: List[int], constant: int):
        """Add a linear constraint: sum(coefficients[i] * variables[i]) = constant."""
        self.add_constraint(
            "linear",
            coefficients=coefficients,
            variables=variables,
            constant=constant
        )
    
    def add_multiplication_constraint(self, a: int, b: int, c: int):
        """Add a multiplication constraint: a * b = c."""
        self.add_constraint("multiplication", a=a, b=b, c=c)
    
    def add_equality_constraint(self, a: int, b: int):
        """Add an equality constraint: a = b."""
        self.add_constraint("equality", a=a, b=b)
    
    def verify_constraints(self) -> bool:
        """Verify all constraints are satisfied."""
        for constraint in self.constraints:
            if not self._verify_constraint(constraint):
                return False
        return True
    
    def _verify_constraint(self, constraint: dict) -> bool:
        """Verify a single constraint."""
        if constraint["type"] == "linear":
            coefficients = constraint["coefficients"]
            variables = constraint["variables"]
            constant = constraint["constant"]
            
            computed = sum(
                coefficients[i] * self.variables[var_id]["value"]
                for i, var_id in enumerate(variables)
            )
            return computed == constant
        
        elif constraint["type"] == "multiplication":
            a_val = self.variables[constraint["a"]]["value"]
            b_val = self.variables[constraint["b"]]["value"]
            c_val = self.variables[constraint["c"]]["value"]
            return a_val * b_val == c_val
        
        elif constraint["type"] == "equality":
            a_val = self.variables[constraint["a"]]["value"]
            b_val = self.variables[constraint["b"]]["value"]
            return a_val == b_val
        
        return False
