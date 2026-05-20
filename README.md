# Web3Sentinel

**Multi-agent blockchain security monitoring system**

Web3Sentinel is an AI-powered security monitoring platform that uses a multi-agent architecture to detect threats, anomalies, and compliance violations across EVM-compatible blockchains in real-time.

## Architecture

```
┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│ Transaction   │────▶│  Anomaly     │────▶│  Threat      │
│ Scanner       │     │  Detector    │     │  Intelligence│
└──────────────┘     └──────────────┘     └──────────────┘
       │                    │                     │
       └────────────┬───────┴─────────┬───────────┘
                    ▼                 ▼
            ┌──────────────┐  ┌──────────────┐
            │   Alert      │  │  Compliance  │
            │   Engine     │  │  Reporter    │
            └──────────────┘  └──────────────┘
                    ▲                 
            ┌──────────────┐         
            │   Wallet     │         
            │   Forensics  │         
            └──────────────┘         
```

### Agents

| Agent | Description |
|-------|-------------|
| **TransactionScanner** | Monitors mempool and confirmed blocks across EVM chains |
| **AnomalyDetector** | ML-based anomaly detection using statistical analysis |
| **ThreatIntelligence** | Aggregates threat data from on-chain and external sources |
| **WalletForensics** | Traces fund flows, clusters wallets, detects mixer usage |
| **AlertEngine** | Generates, scores, deduplicates, and manages security alerts |
| **ComplianceReporter** | AML/compliance reporting and sanctions screening |

## Installation

```bash
# Clone the repository
git clone https://github.com/nousresearch/web3-sentinel.git
cd web3-sentinel

# Install dependencies
pip install -r requirements.txt

# Copy environment config
cp .env.example .env
# Edit .env with your API keys and RPC endpoints
```

## Usage

### CLI Commands

```bash
# Start real-time monitoring
python -m src.main monitor --chains ethereum,polygon --duration 300

# Scan a specific address
python -m src.main scan 0x1234...abcd --chain ethereum

# Generate compliance report
python -m src.main report --format json --output report.json

# View alerts
python -m src.main alerts --severity high --limit 50
```

### Python API

```python
import asyncio
from src.orchestrator import SentinelOrchestrator
from src.core.events import Event, EventType

async def main():
    orchestrator = SentinelOrchestrator()
    await orchestrator.start()
    
    # Inject a transaction event
    event = Event(
        event_type=EventType.MEMPOOL_TX,
        source="custom",
        data={"hash": "0x...", "chain": "ethereum"},
    )
    await orchestrator.inject_event(event)
    
    # Check status
    status = orchestrator.get_system_status()
    print(status)
    
    await orchestrator.stop()

asyncio.run(main())
```

## Development

### Running Tests

```bash
pip install pytest pytest-asyncio
python -m pytest tests/ -v
```

### Project Structure

```
web3-sentinel/
├── src/
│   ├── agents/           # Monitoring agents
│   │   ├── base.py       # Abstract base agent
│   │   ├── tx_scanner.py # Transaction scanner
│   │   ├── anomaly_detector.py
│   │   ├── threat_intel.py
│   │   ├── wallet_forensics.py
│   │   ├── alert_engine.py
│   │   └── compliance_reporter.py
│   ├── core/             # Core infrastructure
│   │   ├── chain.py      # Multi-chain RPC manager
│   │   ├── events.py     # Event bus
│   │   ├── llm.py        # LLM client
│   │   └── memory.py     # Shared memory
│   ├── models/           # Pydantic data models
│   │   ├── transaction.py
│   │   ├── alert.py
│   │   ├── threat.py
│   │   └── report.py
│   ├── utils/            # Utilities
│   │   ├── hex_utils.py
│   │   └── logger.py
│   ├── config.py         # Configuration
│   ├── orchestrator.py   # Main orchestrator
│   └── main.py           # CLI entry point
├── tests/                # Test suite
├── rules/                # Detection rules
├── docs/                 # Documentation
├── .env.example          # Environment template
├── requirements.txt      # Dependencies
├── setup.py              # Package setup
└── LICENSE               # MIT License
```

## Configuration

See `.env.example` for all available configuration options including:
- **Chain RPC URLs** — Endpoints for each supported blockchain
- **LLM Settings** — API keys and model selection
- **Alerting** — Webhook and email configuration
- **Scanning** — Poll intervals and batch sizes
- **Compliance** — AML thresholds and sanctions lists

## License

MIT License — see [LICENSE](LICENSE) for details.
