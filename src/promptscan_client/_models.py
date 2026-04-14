from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class AttackSpan:
    start: int
    end: int


@dataclass
class ScanDetails:
    layer_triggered: Optional[str] = None
    matched_patterns: list[str] = field(default_factory=list)
    attack_span: Optional[AttackSpan] = None
    sanitization_method: Optional[str] = None
    classifier_score: Optional[float] = None
    llm_judge_score: Optional[float] = None


@dataclass
class ScanMeta:
    scan_id: str
    processing_time_ms: float
    model_version: str
    billed_units: int = 1


@dataclass
class ScanResult:
    """Result of a single text scan."""

    injection_detected: bool
    confidence: float
    attack_type: Optional[str] = None
    sanitized_text: Optional[str] = None
    details: ScanDetails = field(default_factory=ScanDetails)
    meta: Optional[ScanMeta] = None

    def __bool__(self) -> bool:
        """Allow ``if result:`` as shorthand for ``if result.injection_detected:``."""
        return self.injection_detected


@dataclass
class BatchScanItem:
    index: int
    injection_detected: bool
    confidence: float
    attack_type: Optional[str] = None
    sanitized_text: Optional[str] = None
    details: ScanDetails = field(default_factory=ScanDetails)
    meta: Optional[ScanMeta] = None

    def __bool__(self) -> bool:
        return self.injection_detected


@dataclass
class BatchScanResult:
    """Result of a batch scan."""

    results: list[BatchScanItem]
    total: int
    injections_found: int

    def __iter__(self):
        return iter(self.results)

    def __len__(self) -> int:
        return self.total

    @property
    def any_detected(self) -> bool:
        return self.injections_found > 0


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

def _parse_details(d: dict) -> ScanDetails:
    span = d.get("attack_span")
    return ScanDetails(
        layer_triggered=d.get("layer_triggered"),
        matched_patterns=d.get("matched_patterns", []),
        attack_span=AttackSpan(**span) if span else None,
        sanitization_method=d.get("sanitization_method"),
        classifier_score=d.get("classifier_score"),
        llm_judge_score=d.get("llm_judge_score"),
    )


def _parse_meta(m: dict) -> ScanMeta:
    return ScanMeta(
        scan_id=m["scan_id"],
        processing_time_ms=m["processing_time_ms"],
        model_version=m["model_version"],
        billed_units=m.get("billed_units", 1),
    )


def _parse_scan_result(data: dict) -> ScanResult:
    return ScanResult(
        injection_detected=data["injection_detected"],
        confidence=data["confidence"],
        attack_type=data.get("attack_type"),
        sanitized_text=data.get("sanitized_text"),
        details=_parse_details(data.get("details", {})),
        meta=_parse_meta(data["meta"]) if "meta" in data else None,
    )


def _parse_batch_result(data: dict) -> BatchScanResult:
    items = []
    for item in data.get("results", []):
        items.append(
            BatchScanItem(
                index=item["index"],
                injection_detected=item["injection_detected"],
                confidence=item["confidence"],
                attack_type=item.get("attack_type"),
                sanitized_text=item.get("sanitized_text"),
                details=_parse_details(item.get("details", {})),
                meta=_parse_meta(item["meta"]) if "meta" in item else None,
            )
        )
    return BatchScanResult(
        results=items,
        total=data.get("total", len(items)),
        injections_found=data.get("injections_found", 0),
    )
