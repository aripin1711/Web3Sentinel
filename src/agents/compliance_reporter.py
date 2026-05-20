"""Compliance Reporter Agent for Web3Sentinel.

Generates AML/compliance reports, screens addresses against sanctions
lists, performs wallet risk assessments, and maintains regulatory
compliance documentation.
"""

from __future__ import annotations

import hashlib
import time
from datetime import datetime, timedelta
from typing import Any, Optional

from src.agents.base import BaseAgent
from src.core.events import Event, EventBus, EventType
from src.core.llm import LLMClient
from src.core.memory import SharedMemory
from src.models.alert import AlertSeverity
from src.models.report import (
    AMLFlag,
    ComplianceReport,
    ComplianceStatus,
    RiskCategory,
    SanctionsHit,
    SanctionsListType,
    WalletRiskProfile,
)


# Simplified sanctions addresses for demo
SANCTIONS_ADDRESSES: dict[str, dict[str, Any]] = {
    "0x8576acc5c05d6ce88f4e49bf65bdf0c62f91353c": {
        "list_type": SanctionsListType.OFAC_SDN,
        "matched_name": "OFAC SDN Example",
        "confidence": 0.95,
        "details": "Known sanctioned entity",
    },
}

# High-risk jurisdiction patterns (simplified)
HIGH_RISK_PATTERNS = {
    "mixer_interaction",
    "darknet_market",
    "ransomware",
    "scam_address",
    "terrorist_financing",
}

# AML thresholds
LARGE_TX_THRESHOLD_ETH = 10.0
RAPID_TRANSFER_COUNT = 10
RAPID_TRANSFER_WINDOW_SECONDS = 3600


class SanctionsScreener:
    """Screens addresses against sanctions lists.

    Attributes:
        sanctions_db: Sanctions address database.
        screening_cache: Cache of already-screened addresses.
    """

    def __init__(
        self,
        sanctions_db: Optional[dict[str, dict[str, Any]]] = None,
    ):
        """Initialize sanctions screener.

        Args:
            sanctions_db: Optional sanctions database override.
        """
        self.sanctions_db = sanctions_db or SANCTIONS_ADDRESSES
        self.screening_cache: dict[str, Optional[SanctionsHit]] = {}

    def screen_address(self, address: str) -> Optional[SanctionsHit]:
        """Screen an address against all sanctions lists.

        Args:
            address: Blockchain address to screen.

        Returns:
            SanctionsHit if match found, None otherwise.
        """
        addr_lower = address.lower()
        if addr_lower in self.screening_cache:
            return self.screening_cache[addr_lower]

        entry = self.sanctions_db.get(addr_lower)
        if entry:
            hit = SanctionsHit(
                list_type=entry.get("list_type", SanctionsListType.OFAC_SDN),
                matched_name=entry.get("matched_name", ""),
                matched_address=addr_lower,
                confidence=entry.get("confidence", 0.5),
                details=entry.get("details", ""),
            )
            self.screening_cache[addr_lower] = hit
            return hit

        self.screening_cache[addr_lower] = None
        return None


class AMLAnalyzer:
    """Performs Anti-Money Laundering analysis on transactions.

    Attributes:
        transaction_history: Recent transactions per address.
        aml_threshold_eth: ETH threshold for flagging.
        flags: Generated AML flags.
    """

    def __init__(self, aml_threshold_eth: float = 10.0):
        """Initialize AML analyzer.

        Args:
            aml_threshold_eth: ETH threshold for large transaction flagging.
        """
        self.transaction_history: dict[str, list[dict[str, Any]]] = {}
        self.aml_threshold_eth = aml_threshold_eth
        self.flags: list[AMLFlag] = []

    def record_transaction(self, tx_data: dict[str, Any]) -> None:
        """Record a transaction for AML analysis.

        Args:
            tx_data: Transaction data dictionary.
        """
        from_addr = tx_data.get("from_address", "")
        to_addr = tx_data.get("to_address", "")
        for addr in [from_addr, to_addr]:
            if addr:
                if addr not in self.transaction_history:
                    self.transaction_history[addr] = []
                self.transaction_history[addr].append(tx_data)

    def analyze_transaction(self, tx_data: dict[str, Any]) -> list[AMLFlag]:
        """Analyze a transaction for AML concerns.

        Args:
            tx_data: Transaction data to analyze.

        Returns:
            List of AML flags generated.
        """
        flags = []
        value_eth = tx_data.get("value_eth", 0)
        from_addr = tx_data.get("from_address", "")
        to_addr = tx_data.get("to_address", "")

        # Large transaction check
        if value_eth >= self.aml_threshold_eth:
            flag = AMLFlag(
                category=RiskCategory.AML,
                description=f"Large transaction: {value_eth:.4f} ETH from {from_addr[:10]}... to {to_addr[:10]}...",
                related_transactions=[tx_data.get("hash", "")],
                related_addresses=[from_addr, to_addr],
                amount_usd=value_eth * 2000,  # approximate
                risk_score=min(100, value_eth * 2),
                filing_required=value_eth >= 50,
            )
            flags.append(flag)

        # Rapid transfer check
        addr_history = self.transaction_history.get(from_addr, [])
        recent_count = sum(
            1 for tx in addr_history
            if time.time() - tx.get("timestamp", time.time()) < RAPID_TRANSFER_WINDOW_SECONDS
        )
        if recent_count >= RAPID_TRANSFER_COUNT:
            flag = AMLFlag(
                category=RiskCategory.AML,
                description=f"Rapid transfer pattern: {recent_count} transactions in 1 hour from {from_addr[:10]}...",
                related_addresses=[from_addr],
                risk_score=60.0,
            )
            flags.append(flag)

        # Structuring detection (many transactions just below threshold)
        near_threshold = sum(
            1 for tx in addr_history
            if self.aml_threshold_eth * 0.5 <= tx.get("value_eth", 0) < self.aml_threshold_eth
        )
        if near_threshold >= 5:
            flag = AMLFlag(
                category=RiskCategory.AML,
                description=f"Possible structuring: {near_threshold} transactions near threshold from {from_addr[:10]}...",
                related_addresses=[from_addr],
                risk_score=75.0,
                filing_required=True,
            )
            flags.append(flag)

        self.flags.extend(flags)
        return flags


class ComplianceReporter(BaseAgent):
    """AML/Compliance reporting agent.

    Screens addresses against sanctions lists, performs AML analysis,
    generates compliance reports, and tracks wallet risk profiles.

    Attributes:
        sanctions_screener: Sanctions screening engine.
        aml_analyzer: AML analysis engine.
        wallet_profiles: Tracked wallet risk profiles.
        compliance_reports: Generated reports.
        aml_threshold: ETH threshold for AML flagging.
    """

    def __init__(
        self,
        memory: SharedMemory,
        event_bus: EventBus,
        llm_client: Optional[LLMClient] = None,
        aml_threshold_eth: float = 10.0,
    ):
        """Initialize the Compliance Reporter.

        Args:
            memory: Shared memory store.
            event_bus: Event bus.
            llm_client: Optional LLM client.
            aml_threshold_eth: ETH threshold for AML flagging.
        """
        super().__init__(
            name="ComplianceReporter",
            description="AML/compliance reporting and sanctions screening",
            memory=memory,
            event_bus=event_bus,
            llm_client=llm_client,
        )
        self.sanctions_screener = SanctionsScreener()
        self.aml_analyzer = AMLAnalyzer(aml_threshold_eth=aml_threshold_eth)
        self.wallet_profiles: dict[str, WalletRiskProfile] = {}
        self.compliance_reports: list[ComplianceReport] = []
        self.aml_threshold = aml_threshold_eth
        self._tx_count = 0
        self._flagged_count = 0

    async def setup(self) -> None:
        """Initialize compliance agent."""
        self.logger.info("Compliance reporter initialized")

    async def cleanup(self) -> None:
        """Save compliance state."""
        await self.memory.set(
            "compliance_reports_count",
            len(self.compliance_reports),
            namespace="stats",
        )
        await self.memory.set(
            "wallets_screened",
            len(self.wallet_profiles),
            namespace="stats",
        )

    def get_subscribed_events(self) -> list[EventType]:
        """Return event types this agent handles.

        Returns:
            List of EventType values.
        """
        return [EventType.TX_DETECTED, EventType.THREAT_DETECTED]

    async def process_event(self, event: Event) -> Optional[Event]:
        """Process a transaction for compliance screening.

        Args:
            event: Transaction event.

        Returns:
            AML_FLAG or SANCTIONS_HIT event if compliance issues found.
        """
        tx_data = event.data.get("transaction", {})
        from_addr = tx_data.get("from_address", "")
        to_addr = tx_data.get("to_address", "")
        self._tx_count += 1

        # Record for AML analysis
        tx_data["timestamp"] = time.time()
        self.aml_analyzer.record_transaction(tx_data)

        # Sanctions screening
        for addr in [from_addr, to_addr]:
            if addr:
                hit = self.sanctions_screener.screen_address(addr)
                if hit:
                    self._flagged_count += 1
                    return Event(
                        event_type=EventType.SANCTIONS_HIT,
                        source=self.name,
                        data={
                            "transaction": tx_data,
                            "matched_address": addr,
                            "list_type": hit.list_type.value,
                            "matched_name": hit.matched_name,
                            "confidence": hit.confidence,
                        },
                    )

        # AML analysis
        aml_flags = self.aml_analyzer.analyze_transaction(tx_data)
        if aml_flags:
            self._flagged_count += 1
            highest_risk = max(aml_flags, key=lambda f: f.risk_score)
            return Event(
                event_type=EventType.AML_FLAG,
                source=self.name,
                data={
                    "transaction": tx_data,
                    "category": highest_risk.category.value,
                    "description": highest_risk.description,
                    "risk_score": highest_risk.risk_score,
                    "filing_required": highest_risk.filing_required,
                    "flag_count": len(aml_flags),
                },
            )

        # Update wallet profiles
        self._update_wallet_profile(from_addr, tx_data, "sender")
        self._update_wallet_profile(to_addr, tx_data, "recipient")

        return None

    def _update_wallet_profile(
        self, address: str, tx_data: dict[str, Any], role: str
    ) -> None:
        """Update or create a wallet risk profile.

        Args:
            address: Wallet address.
            tx_data: Transaction data.
            role: Role in transaction (sender/recipient).
        """
        if not address:
            return
        addr_lower = address.lower()
        if addr_lower not in self.wallet_profiles:
            self.wallet_profiles[addr_lower] = WalletRiskProfile(
                address=addr_lower,
                chain=tx_data.get("chain", "ethereum"),
            )
        profile = self.wallet_profiles[addr_lower]
        profile.transaction_count += 1
        value_usd = tx_data.get("value_eth", 0) * 2000
        if role == "sender":
            profile.total_sent_usd += value_usd
        else:
            profile.total_received_usd += value_usd
        profile.last_activity = datetime.utcnow()

        # Update compliance status based on risk
        sanctions_hit = self.sanctions_screener.screen_address(addr_lower)
        if sanctions_hit:
            profile.compliance_status = ComplianceStatus.BLOCKED
            profile.risk_score = 100.0
            profile.risk_categories.append(RiskCategory.SANCTIONS)

    async def generate_compliance_report(
        self,
        time_range_hours: int = 24,
    ) -> ComplianceReport:
        """Generate a comprehensive compliance report.

        Args:
            time_range_hours: Hours of history to include.

        Returns:
            Generated compliance report.
        """
        now = datetime.utcnow()
        start = now - timedelta(hours=time_range_hours)

        wallet_profiles = list(self.wallet_profiles.values())
        aml_flags = self.aml_analyzer.flags

        total_value = sum(p.total_sent_usd + p.total_received_usd for p in wallet_profiles)

        report = ComplianceReport(
            report_type="periodic",
            time_range_start=start,
            time_range_end=now,
            wallet_profiles=wallet_profiles[:100],
            aml_flags=aml_flags[:100],
            total_transactions_analyzed=self._tx_count,
            total_value_usd=total_value,
            flagged_transactions=self._flagged_count,
            executive_summary=f"Analyzed {self._tx_count} transactions across "
            f"{len(wallet_profiles)} wallets. "
            f"Flagged {self._flagged_count} for review.",
            recommendations=[
                "Review flagged transactions for potential AML concerns",
                "Verify sanctions hits with manual review",
                "Update sanctions screening lists",
            ],
            generated_by="ComplianceReporter",
        )

        self.compliance_reports.append(report)
        return report

    def get_wallet_risk_profile(self, address: str) -> Optional[WalletRiskProfile]:
        """Get the risk profile for a wallet.

        Args:
            address: Wallet address.

        Returns:
            WalletRiskProfile if found, None otherwise.
        """
        return self.wallet_profiles.get(address.lower())

    def get_compliance_stats(self) -> dict[str, Any]:
        """Get compliance statistics.

        Returns:
            Dictionary of compliance metrics.
        """
        return {
            "total_transactions": self._tx_count,
            "flagged_transactions": self._flagged_count,
            "wallets_tracked": len(self.wallet_profiles),
            "reports_generated": len(self.compliance_reports),
            "aml_flags": len(self.aml_analyzer.flags),
            "sanctions_hits": len(self.sanctions_screener.screening_cache),
        }
