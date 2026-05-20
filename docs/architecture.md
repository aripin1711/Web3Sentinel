# Web3Sentinel Architecture

## Overview

Web3Sentinel uses a **multi-agent pipeline architecture** where specialized monitoring agents communicate through an asynchronous event bus. Each agent has a specific responsibility in the security monitoring workflow.

## Core Components

### Event Bus (`core/events.py`)
- Publish-subscribe messaging between agents
- Typed events with priority and TTL
- Event history and replay capability

### Shared Memory (`core/memory.py`)
- Thread-safe key-value store for agent coordination
- Namespaced storage with TTL support
- List and set operations for complex data

### Chain Manager (`core/chain.py`)
- Multi-chain RPC connection management
- Health monitoring and rate limiting
- Unified interface across EVM chains

### LLM Client (`core/llm.py`)
- AI-enhanced transaction analysis
- Token usage tracking and cost estimation
- Offline simulation mode for development

## Agent Pipeline

```
Mempool/Blocks → TransactionScanner → AnomalyDetector → ThreatIntelligence
                                          ↓
                                    WalletForensics → AlertEngine → ComplianceReporter
```

### 1. Transaction Scanner
- Monitors mempool and confirmed blocks
- Classifies transactions by type (transfer, swap, flash loan, etc.)
- Initial risk scoring (0-100)
- Extracts token transfer information

### 2. Anomaly Detector
- Statistical analysis (z-score, IQR, rolling windows)
- Pattern detection (sandwich attacks, wash trading, flash loans)
- Configurable anomaly thresholds

### 3. Threat Intelligence
- Known scam/exploit address database
- Exploit signature matching
- External threat feed integration
- Address and contract reputation scoring

### 4. Wallet Forensics
- Fund flow graph construction and traversal
- Wallet clustering by transaction relationships
- Mixer/privacy tool detection
- Fund splitting and consolidation detection

### 5. Alert Engine
- Multi-factor severity scoring
- Alert deduplication with configurable windows
- Lifecycle management (open → acknowledged → resolved)
- Category-based filtering

### 6. Compliance Reporter
- Sanctions list screening (OFAC, EU, UN)
- AML flag generation (large txs, rapid transfers, structuring)
- Wallet risk profiling
- Periodic compliance report generation

## Data Flow

1. **Ingestion**: TransactionScanner receives raw blockchain data
2. **Classification**: Transactions are typed and risk-scored
3. **Analysis**: AnomalyDetector and ThreatIntelligence analyze patterns
4. **Forensics**: WalletForensics traces fund flows
5. **Alerting**: AlertEngine generates scored, deduplicated alerts
6. **Compliance**: ComplianceReporter screens for regulatory issues

## Configuration

All configuration flows through `config.py` using pydantic-settings:
- Environment variables
- `.env` file
- Programmatic overrides
