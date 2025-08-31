# Verifiable Agent: Cryptographically Secure AI Pipeline

An implementation of end-to-end verifiable AI pipelines using zero-knowledge proofs, inspired by the research in cryptographically verifiable AI systems.

## Overview

This project implements a verifiable AI agent that uses zero-knowledge proofs (ZKPs) to ensure:

- **Training Verification** (ZKPoTs): Cryptographic proof that models were trained correctly
- **Inference Verification** (ZKPoIs): Proof that model outputs are computed correctly  
- **Data Provenance**: Verification of data authenticity without exposing sensitive information
- **Machine Unlearning**: Verifiable removal of data from trained models

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Verifiable AI Pipeline                   │
├─────────────────────────────────────────────────────────────┤
│  Data Layer    │  Training Layer │  Inference Layer │ Audit │
│  ┌──────────┐  │  ┌───────────┐  │  ┌────────────┐  │ Layer │
│  │   Data   │  │  │  Training │  │  │ Inference  │  │   │   │
│  │Provenance│──┼──┤     +     │──┼──┤     +      │──┼───┤   │
│  │   ZKP    │  │  │   ZKPoT   │  │  │   ZKPoI    │  │   │   │
│  └──────────┘  │  └───────────┘  │  └────────────┘  │   │   │
└─────────────────────────────────────────────────────────────┘
```

## Quick Start

```bash
# Clone the repository
git clone <repository-url>
cd verifiable-agent

# Setup virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -r requirements.txt

# Run the demo with different commands
python demo.py help        # Show all available commands
python demo.py full        # Complete end-to-end demo (all 6 components)
python demo.py basic       # Basic demo (training + inference)
python demo.py unlearning  # Unlearning demo (GDPR compliance)
```

## Components

- `src/crypto/` - Core cryptographic primitives
  - `secp256k1.py` - Full secp256k1 elliptic curve implementation
  - `zkp.py` - Zero-knowledge proof system
  - `unlearning.py` - Zero-knowledge proof of unlearning (ZKPoU)
  - `commitments.py` - Pedersen commitment schemes
  - `hash.py` - Cryptographic hash functions
- `src/zkp/` - Legacy ZKP implementations (moved to temp/)
- `src/core/` - Core pipeline orchestration
- `demo.py` - Main demonstration script with multiple commands

## Demo Results

✅ **Successfully Implemented**: Complete verifiable AI pipeline with zero-knowledge proofs  
✅ **Verified Components**: Data provenance, training correctness, inference validity  
✅ **Security Guarantees**: End-to-end cryptographic verification with privacy preservation  

See [DEMO_RESULTS.md](DEMO_RESULTS.md) for detailed execution results and analysis.

## Key Features Demonstrated

- **Zero-Knowledge Proof of Training (ZKPoT)**: Cryptographically prove model training correctness
- **Zero-Knowledge Proof of Inference (ZKPoI)**: Verify inference computations without revealing model
- **Data Provenance Verification**: Ensure data integrity and authenticity throughout pipeline
- **Complete Audit Trail**: Tamper-evident verification chain with cryptographic guarantees

## Research Reference

Implementation inspired by research in end-to-end verifiable AI pipelines using cryptographic methods for enhanced security and trust, particularly the concepts from papers on ZKPoTs and ZKPoIs for AI verification.
