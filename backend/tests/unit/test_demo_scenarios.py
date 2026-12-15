"""The synthetic demo scenarios agree with the real parsers and rule catalogs.

scripts/demo_scenarios.py checks the scenarios end to end on a running stack. This
offline test catches a broken manifest earlier: every log must parse, single-event
expectations must match the real evaluators exactly, and correlation evidence must
carry the shared entity keys the rule groups by. Without those keys the live
correlator can never fire, which a manifest alone would not reveal.
"""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from app.modules.correlation.builtin import BUILTIN_RULES as CORRELATION_RULES
from app.modules.correlation.engine import condition_matches, entity_keys
from app.modules.detections.builtin import BUILTIN_RULES as SINGLE_EVENT_RULES
from app.modules.detections.builtin import evaluate
from app.modules.normalization.parsers import NormalizationContext, normalize
from app.modules.normalization.schemas import NormalizedSecurityEvent

SCENARIOS = Path(__file__).resolve().parents[3] / "demo" / "scenarios"
NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
SINGLE = {rule.id: rule for rule in SINGLE_EVENT_RULES}
CORRELATION = {rule.id: rule for rule in CORRELATION_RULES}


def manifests() -> list[dict[str, Any]]:
    return [json.loads(path.read_text("utf-8")) for path in sorted(SCENARIOS.glob("*.json"))]


def parsed(scenario: dict[str, Any]) -> dict[str, NormalizedSecurityEvent]:
    source_id = UUID(int=7)
    events = {}
    for position, event in enumerate(scenario["events"]):
        moment = NOW + timedelta(seconds=event["offset_seconds"])
        raw = event["raw_event"]
        if isinstance(raw, str):
            raw = raw.replace("{syslog_time}", f"{moment:%b} {moment.day:2d} {moment:%H:%M:%S}")
        context = NormalizationContext(
            event_id=UUID(int=position + 1),
            source_id=source_id,
            dataset_id=UUID(int=8),
            run_id=UUID(int=0),
            source_event_id=event["source_event_id"],
            mode="live",
            source_name=f"scenario-{scenario['id']}",
            source_type=event["source_type"],
            timezone="UTC",
            received_at=NOW,
            processed_at=NOW,
            raw_sha256="ab" * 32,
        )
        envelope = {
            "source_type": event["source_type"],
            "timestamp": moment.isoformat(),
            "raw_event": raw,
        }
        events[event["source_event_id"]] = normalize(envelope, context)
    return events


SCENARIO_IDS = [scenario["id"] for scenario in manifests()]


def test_there_are_scenarios() -> None:
    assert len(SCENARIO_IDS) >= 5


@pytest.mark.parametrize("scenario", manifests(), ids=SCENARIO_IDS)
def test_expected_rules_exist_with_the_catalog_severity(scenario: dict[str, Any]) -> None:
    for alert in scenario["expected"]["alerts"]:
        catalog = SINGLE if alert["detection_type"] == "single_event" else CORRELATION
        assert alert["detection_type"] in {"single_event", "correlation"}
        assert alert["rule_id"] in catalog
        assert catalog[alert["rule_id"]].severity == alert["severity"]


@pytest.mark.parametrize("scenario", manifests(), ids=SCENARIO_IDS)
def test_single_event_rules_match_exactly_the_expected_logs(scenario: dict[str, Any]) -> None:
    events = parsed(scenario)
    actual = sorted(
        (match.rule.id, log)
        for log, event in events.items()
        for match in evaluate(event.model_dump(mode="json"))
    )
    expected = sorted(
        (alert["rule_id"], log)
        for alert in scenario["expected"]["alerts"]
        if alert["detection_type"] == "single_event"
        for log in alert["evidence"]
    )
    assert actual == expected


@pytest.mark.parametrize("scenario", manifests(), ids=SCENARIO_IDS)
def test_correlation_evidence_fits_the_rule(scenario: dict[str, Any]) -> None:
    events = parsed(scenario)
    for alert in scenario["expected"]["alerts"]:
        if alert["detection_type"] != "correlation":
            continue
        rule = CORRELATION[alert["rule_id"]]
        evidence = [events[log] for log in alert["evidence"]]
        assert len(evidence) == sum(stage.count for stage in rule.pattern.stages)
        stages = [stage for stage in rule.pattern.stages for _ in range(stage.count)]
        ordered = sorted(evidence, key=lambda event: event.timestamp)
        for stage, event in zip(stages, ordered, strict=True):
            assert condition_matches(stage.condition, event.model_dump(mode="json"))
        span = ordered[-1].timestamp - ordered[0].timestamp
        assert span <= timedelta(seconds=rule.pattern.window_seconds)
        keys = [entity_keys(event) for event in evidence]
        for field in rule.pattern.group_by:
            values = {key[field] for key in keys}
            assert len(values) == 1 and None not in values, f"{field} differs or is missing"
        # A negative-control log must not share every grouping key with the evidence.
        for log in scenario["expected"]["silent"]:
            silent = entity_keys(events[log])
            assert any(silent[field] != keys[0][field] for field in rule.pattern.group_by)
