"""Compliance report models for Web3Sentinel.

Defines data structures for AML reports, sanctions screening results,
wallet risk assessments, and regulatory compliance documentation.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class ComplianceStatus(str, Enum):
    """Compliance check result status."""

    CLEAR = "clear"
    FLAGGED = "flagged"
    BLOCKED = "blocked"
    UNDER_REVIEW = "under_review"
    EXEMPT = "exempt"


class SanctionsListType(str, Enum):
    """Types of sanctions lists screened against."""

    OFAC_SDN = "ofac_sdn"
    EU_SANCTIONS = "eu_sanctions"
    UN_SANCTIONS = "un_sanctions"
    UK_SANCTIONS = "uk_sanctions"
    CRYPTO_SPECIFIC = "crypto_specific"


class RiskCategory(str, Enum):
    """Categories of compliance risk."""

    AML = "aml"
    SANCTIONS = "sanctions"
    FRAUD = "fraud"
    DARKNET = "darknet"
    MIXER = "mixer"
    HIGH_RISK_JURISDICTION = "high_risk_jurisdiction"
    PEP = "politically_exposed_person"
    TAX_EVASION = "tax_evasion"
    ILLICIT_SOURCE = "illicit_source"


class WalletRiskProfile(BaseModel):
    """Risk profile for a blockchain wallet address.

    Attributes:
        address: Wallet address being assessed.
        chain: Blockchain network.
        risk_score: Overall risk score 0-100.
        risk_categories: Specific risk categories flagged.
        total_received_usd: Total USD value received.
        total_sent_usd: Total USD value sent.
        transaction_count: Number of transactions.
        first_seen: When wallet was first observed.
        last_activity: Most recent activity.
        associated_labels: Known labels (exchange, DeFi, etc.).
        counterparty_risk: Risk score of counterparties.
        compliance_status: Overall compliance determination.
        sanctions_hits: Any sanctions list matches.
        notes: Analyst notes.
    """

    address: str = Field(..., min_length=1)
    chain: str = Field(default="ethereum")
    risk_score: float = Field(default=0.0, ge=0, le=100)
    risk_categories: list[RiskCategory] = Field(default_factory=list)
    total_received_usd: float = Field(default=0.0, ge=0)
    total_sent_usd: float = Field(default=0.0, ge=0)
    transaction_count: int = Field(default=0, ge=0)
    first_seen: Optional[datetime] = None
    last_activity: Optional[datetime] = None
    associated_labels: list[str] = Field(default_factory=list)
    counterparty_risk: float = Field(default=0.0, ge=0, le=100)
    compliance_status: ComplianceStatus = Field(default=ComplianceStatus.CLEAR)
    sanctions_hits: list[SanctionsHit] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class SanctionsHit(BaseModel):
    """A match against a sanctions screening list.

    Attributes:
        list_type: Which sanctions list was matched.
        matched_name: Name that matched.
        matched_address: On-chain address matched.
        confidence: Match confidence 0.0-1.0.
        details: Additional match details.
        verified: Whether the match has been manually verified.
    """

    list_type: SanctionsListType
    matched_name: str = Field(default="")
    matched_address: str = Field(default="")
    confidence: float = Field(default=0.5, ge=0, le=1.0)
    details: str = Field(default="")
    verified: bool = False


class AMLFlag(BaseModel):
    """An Anti-Money Laundering flag on a transaction or wallet.

    Attributes:
        id: Flag identifier.
        category: Type of AML concern.
        description: Detailed description.
        related_transactions: Transaction hashes involved.
        related_addresses: Addresses involved.
        amount_usd: Total USD amount involved.
        risk_score: Risk score for this flag 0-100.
        auto_generated: Whether this was auto-generated.
        reviewed: Whether a human has reviewed this flag.
        filing_required: Whether regulatory filing is needed.
    """

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    category: RiskCategory = Field(default=RiskCategory.AML)
    description: str = Field(default="")
    related_transactions: list[str] = Field(default_factory=list)
    related_addresses: list[str] = Field(default_factory=list)
    amount_usd: float = Field(default=0.0, ge=0)
    risk_score: float = Field(default=50.0, ge=0, le=100)
    auto_generated: bool = True
    reviewed: bool = False
    filing_required: bool = False


class ComplianceReport(BaseModel):
    """A comprehensive compliance report.

    Attributes:
        id: Report identifier.
        report_type: Type of compliance report.
        generated_at: When the report was created.
        time_range_start: Start of reporting period.
        time_range_end: End of reporting period.
        wallet_profiles: Wallet risk assessments included.
        aml_flags: AML flags generated.
        total_transactions_analyzed: Number of txs analyzed.
        total_value_usd: Total USD value analyzed.
        flagged_transactions: Number of flagged transactions.
        sanctions_hits: Sanctions matches found.
        executive_summary: High-level summary.
        detailed_findings: Detailed analysis.
        recommendations: Recommended next steps.
        generated_by: Agent or person who generated the report.
    """

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    report_type: str = Field(default="periodic")
    generated_at: datetime = Field(default_factory=datetime.utcnow)
    time_range_start: datetime = Field(default_factory=datetime.utcnow)
    time_range_end: datetime = Field(default_factory=datetime.utcnow)
    wallet_profiles: list[WalletRiskProfile] = Field(default_factory=list)
    aml_flags: list[AMLFlag] = Field(default_factory=list)
    total_transactions_analyzed: int = Field(default=0, ge=0)
    total_value_usd: float = Field(default=0.0, ge=0)
    flagged_transactions: int = Field(default=0, ge=0)
    sanctions_hits: list[SanctionsHit] = Field(default_factory=list)
    executive_summary: str = Field(default="")
    detailed_findings: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    generated_by: str = Field(default="ComplianceReporter")

    @property
    def flag_rate(self) -> float:
        """Calculate the percentage of flagged transactions.

        Returns:
            Percentage of transactions flagged (0.0-100.0).
        """
        if self.total_transactions_analyzed == 0:
            return 0.0
        return (self.flagged_transactions / self.total_transactions_analyzed) * 100.0

    @property
    def risk_summary(self) -> dict[str, int]:
        """Summarize risk categories across all flags.

        Returns:
            Dictionary mapping risk category to count.
        """
        summary: dict[str, int] = {}
        for flag in self.aml_flags:
            cat = flag.category.value
            summary[cat] = summary.get(cat, 0) + 1
        return summary
