"""Run every synthetic scenario in demo/scenarios against the real local API.

Each scenario is a JSON manifest with raw source logs and the expected outcome:
which rules alert (with their evidence), how many cases open automatically and which
logs must stay silent. For every scenario the script signs in as an existing Admin,
creates a new log source, sends the logs once and checks the whole path

    log -> parser/normalisation -> detection/correlation -> alert -> case

through the public API only. It then checks duplicate handling on the same source:

* the same request again (same Idempotency-Key) returns the original receipt,
* the same logs in a new request are reported as duplicates of the same events,
* a changed log reusing a known source_event_id is rejected with HTTP 409,
* afterwards there are still exactly the expected alerts and cases.

Timestamps are set relative to the moment of sending (offset_seconds), because the
live correlator only accepts logs up to 120 s old and waits that long before it
closes a window. A full run therefore takes about three minutes.

Only Python's standard library is needed. Credentials are read exactly as in
demo_start_here.py; no secret is printed. Sources are disabled at the end; alerts
and cases stay in the panel for review.
"""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import re
import sys
import time
from collections import Counter
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any
from uuid import uuid4

try:  # Run as `python scripts/demo_scenarios.py`.
    import check_runtime as runtime
    import demo_start_here as start_here
except ModuleNotFoundError:  # Imported as `scripts.demo_scenarios` by the tests.
    from scripts import check_runtime as runtime  # type: ignore[import-not-found,no-redef]
    from scripts import demo_start_here as start_here  # type: ignore[no-redef]

CheckFailed = runtime.CheckFailed
Session = start_here.Session
ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = ROOT / "demo/scenarios"
MAX_MANIFEST_BYTES = 65536
MAX_EVENTS = 50
SOURCE_TYPES = {
    "generic_json",
    "linux_auth",
    "windows_auth",
    "windows_process",
    "firewall",
    "nginx",
}
SEVERITIES = {"low", "medium", "high", "critical"}
DETECTION_TYPES = {"single_event", "correlation", "sigma", "intelligence"}
# High and Critical alerts open a case automatically; see docs/incidents.md.
CASE_SEVERITIES = {"high", "critical"}
# Live correlation rejects logs older than 120 s (ALLOWED_LATENESS_SECONDS) and
# more than 30 s in the future (MAX_FUTURE_SECONDS).
MIN_OFFSET, MAX_OFFSET = -110, 0
SCENARIO_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
# Documentation and private ranges only: RFC 5737, RFC 3849, RFC 1918.
ALLOWED_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "2001:db8::/32",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    )
)
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")

Requester = Any


@dataclass(frozen=True)
class ExpectedAlert:
    rule_id: str
    severity: str
    detection_type: str
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    source_types: tuple[str, ...]
    events: tuple[dict[str, Any], ...]
    alerts: tuple[ExpectedAlert, ...]
    incidents: int
    silent: tuple[str, ...]
    path: Path

    @property
    def needs_correlation(self) -> bool:
        return any(alert.detection_type == "correlation" for alert in self.alerts)


@dataclass
class Outcome:
    scenario: Scenario
    source_id: str = ""
    dataset_id: str = ""
    token: str = field(default="", repr=False)
    key: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    batch_id: str = ""
    events: dict[str, str] = field(default_factory=dict)  # source_event_id -> event id
    latest: datetime | None = None
    alerts: list[dict[str, Any]] = field(default_factory=list)
    incident_ids: list[str] = field(default_factory=list)
    duplicate_batch_id: str = ""


def _fail(path: Path, message: str) -> CheckFailed:
    return CheckFailed(f"Scenario {path.name}: {message}")


def _ip_values(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [ip for item in value.values() for ip in _ip_values(item)]
    if isinstance(value, list):
        return [ip for item in value for ip in _ip_values(item)]
    if isinstance(value, str):
        return IPV4.findall(value)
    return []


def parse_scenario(path: Path) -> Scenario:
    """Validate one manifest strictly: a typo must fail here, not pass silently."""
    try:
        raw = path.read_bytes()
    except OSError:
        raise CheckFailed(f"Scenario not found: {path}") from None
    if len(raw) > MAX_MANIFEST_BYTES:
        raise _fail(path, "exceeds the size limit")
    try:
        body = json.loads(raw)
    except (ValueError, UnicodeError):
        raise _fail(path, "is not valid JSON") from None
    if not isinstance(body, dict) or set(body) != {
        "id",
        "title",
        "description",
        "source_types",
        "events",
        "expected",
    }:
        raise _fail(path, "needs exactly id, title, description, source_types, events, expected")
    scenario_id = body["id"]
    if not isinstance(scenario_id, str) or not SCENARIO_ID.fullmatch(scenario_id):
        raise _fail(path, "id must be lowercase words joined by hyphens")
    if not all(isinstance(body[name], str) and body[name] for name in ("title", "description")):
        raise _fail(path, "title and description are required")
    source_types = body["source_types"]
    if (
        not isinstance(source_types, list)
        or not source_types
        or not set(source_types) <= SOURCE_TYPES
        or sorted(set(source_types)) != source_types
    ):
        raise _fail(path, "source_types must be a sorted list of supported types")
    events = body["events"]
    if not isinstance(events, list) or not 0 < len(events) <= MAX_EVENTS:
        raise _fail(path, f"events must hold 1..{MAX_EVENTS} logs")
    ids: list[str] = []
    for event in events:
        if not isinstance(event, dict) or set(event) != {
            "source_type",
            "source_event_id",
            "offset_seconds",
            "raw_event",
        }:
            raise _fail(
                path, "each event needs source_type, source_event_id, offset_seconds, raw_event"
            )
        if event["source_type"] not in source_types:
            raise _fail(path, "an event uses a source type the scenario does not declare")
        if not isinstance(event["source_event_id"], str) or not event["source_event_id"]:
            raise _fail(path, "source_event_id must be a non-empty string")
        offset = event["offset_seconds"]
        if type(offset) is not int or not MIN_OFFSET <= offset <= MAX_OFFSET:
            raise _fail(path, f"offset_seconds must be an integer in {MIN_OFFSET}..{MAX_OFFSET}")
        if not isinstance(event["raw_event"], (str, dict)):
            raise _fail(path, "raw_event must be a log line or a JSON object")
        for value in _ip_values(event["raw_event"]):
            address = ipaddress.ip_address(value)
            if not any(address in network for network in ALLOWED_NETWORKS):
                raise _fail(path, f"{value} is not a documentation or private address")
        ids.append(event["source_event_id"])
    if len(set(ids)) != len(ids):
        raise _fail(path, "source_event_id values must be unique")
    expected = body["expected"]
    if not isinstance(expected, dict) or set(expected) != {"alerts", "incidents", "silent"}:
        raise _fail(path, "expected needs exactly alerts, incidents, silent")
    alerts: list[ExpectedAlert] = []
    if not isinstance(expected["alerts"], list):
        raise _fail(path, "expected.alerts must be a list")
    for item in expected["alerts"]:
        if not isinstance(item, dict) or set(item) != {
            "rule_id",
            "severity",
            "detection_type",
            "evidence",
        }:
            raise _fail(path, "each alert needs rule_id, severity, detection_type, evidence")
        evidence = item["evidence"]
        if (
            not isinstance(item["rule_id"], str)
            or item["severity"] not in SEVERITIES
            or item["detection_type"] not in DETECTION_TYPES
            or not isinstance(evidence, list)
            or not evidence
            or not set(evidence) <= set(ids)
            or len(set(evidence)) != len(evidence)
        ):
            raise _fail(path, "an expected alert is malformed or cites an unknown log")
        alerts.append(
            ExpectedAlert(
                item["rule_id"], item["severity"], item["detection_type"], tuple(evidence)
            )
        )
    silent = expected["silent"]
    if not isinstance(silent, list) or not set(silent) <= set(ids):
        raise _fail(path, "expected.silent must list known source_event_id values")
    cited = {log for alert in alerts for log in alert.evidence}
    if cited & set(silent):
        raise _fail(path, "a log cannot be both evidence and silent")
    incidents = expected["incidents"]
    # Each High/Critical alert opens its own case; nothing else opens one.
    if incidents != sum(alert.severity in CASE_SEVERITIES for alert in alerts):
        raise _fail(path, "expected.incidents must equal the number of High/Critical alerts")
    return Scenario(
        id=scenario_id,
        title=body["title"],
        source_types=tuple(source_types),
        events=tuple(events),
        alerts=tuple(alerts),
        incidents=incidents,
        silent=tuple(silent),
        path=path,
    )


def load_scenarios(directory: Path, only: list[str] | None = None) -> list[Scenario]:
    paths = sorted(directory.glob("*.json"))
    scenarios = [parse_scenario(path) for path in paths]
    if not scenarios:
        raise CheckFailed(f"No scenarios in {directory}")
    names = [scenario.id for scenario in scenarios]
    if len(set(names)) != len(names):
        raise CheckFailed("Scenario ids must be unique")
    if only:
        unknown = sorted(set(only) - set(names))
        if unknown:
            raise CheckFailed("Unknown scenario: " + ", ".join(unknown))
        scenarios = [scenario for scenario in scenarios if scenario.id in only]
    return scenarios


def syslog_time(moment: datetime) -> str:
    return f"{moment:%b} {moment.day:2d} {moment:%H:%M:%S}"


def build_payload(scenario: Scenario, now: datetime) -> tuple[dict[str, Any], datetime]:
    """Stamp each log relative to now; text logs get a matching syslog prefix."""
    events = []
    latest: datetime | None = None
    for event in scenario.events:
        moment = (now + timedelta(seconds=event["offset_seconds"])).replace(microsecond=0)
        latest = moment if latest is None else max(latest, moment)
        raw = deepcopy(event["raw_event"])
        if isinstance(raw, str):
            raw = raw.replace("{syslog_time}", syslog_time(moment))
        events.append(
            {
                "source_type": event["source_type"],
                "source_event_id": event["source_event_id"],
                "timestamp": moment.isoformat().replace("+00:00", "Z"),
                "raw_event": raw,
            }
        )
    assert latest is not None  # parse_scenario requires at least one log
    return {"events": events}, latest


def send(api: Requester, token: str, payload: dict[str, Any], key: str, label: str) -> Any:
    receipt, _ = api.request(
        "POST",
        "/api/v1/events",
        expected=202,
        label=label,
        token=token,
        payload=payload,
        headers={"Idempotency-Key": key},
    )
    return receipt


def batch_records(api: Requester, token: str, batch_id: str, count: int) -> dict[str, str] | None:
    """Return {source position: event id} once every record was checked by the rules."""
    status, _ = api.request(
        "GET",
        f"/api/v1/events/batches/{batch_id}",
        expected=200,
        label="Processing status",
        token=token,
    )
    records = status.get("records")
    if not isinstance(records, list) or len(records) != count:
        raise CheckFailed("Processing status: unexpected receipt records")
    found: dict[str, str] = {}
    for position, record in enumerate(records):
        if not isinstance(record, dict):
            raise CheckFailed("Processing status: unexpected receipt records")
        if record.get("state") == "quarantined" or record.get("pipeline_state") in {
            "quarantined",
            "projection_failed",
        }:
            raise CheckFailed("A log entered quarantine; check relay, worker and processor")
        if record.get("detection_state") != "processed":
            return None
        found[str(position)] = runtime.identity(record, "event_id", "Processed event")
    return found


def live_watermark(api: Requester, session: Session) -> datetime | None:
    body, _ = api.request(
        "GET",
        "/api/v1/correlations/status",
        expected=200,
        label="Correlation status",
        token=session.access,
    )
    scopes = body.get("scopes")
    if not isinstance(scopes, list):
        raise CheckFailed("Correlation status: unexpected response shape")
    for scope in scopes:
        if isinstance(scope, dict) and scope.get("namespace") == "live":
            value = scope.get("watermark")
            if isinstance(value, str):
                return datetime.fromisoformat(value.replace("Z", "+00:00"))
    return None


def create_source(api: Requester, session: Session, outcome: Outcome) -> None:
    created, _ = api.request(
        "POST",
        "/api/v1/sources",
        expected=201,
        label="Scenario source creation",
        token=session.access,
        payload={
            "name": f"scenario-{outcome.scenario.id}-{uuid4().hex[:8]}"[:120],
            "source_types": list(outcome.scenario.source_types),
            "timezone": "UTC",
        },
    )
    source, credential = created.get("source"), created.get("credential")
    if not isinstance(source, dict) or not isinstance(credential, dict):
        raise CheckFailed("Scenario source creation: unexpected response shape")
    outcome.source_id = runtime.identity(source, "id", "Scenario source creation")
    outcome.dataset_id = runtime.identity(source, "dataset_id", "Scenario source creation")
    outcome.token = runtime.text_field(credential, "token", "Scenario source creation")
    if not re.fullmatch(r"aegis_ingest_[A-Za-z0-9_-]{43}", outcome.token):
        raise CheckFailed("Scenario source creation: invalid credential shape")


def check_alerts(
    api: Requester, session: Session, outcome: Outcome, items: list[dict[str, Any]]
) -> None:
    scenario = outcome.scenario
    by_event = {event_id: log for log, event_id in outcome.events.items()}
    want = Counter((a.rule_id, a.severity, a.detection_type) for a in scenario.alerts)
    got = Counter(
        (item.get("rule_id"), item.get("severity"), item.get("detection_type")) for item in items
    )
    if got != want:
        raise CheckFailed(
            f"{scenario.id}: expected alerts {sorted(want.elements())}, "
            f"got {sorted(map(str, got.elements()))}"
        )
    remaining = list(scenario.alerts)
    for item in items:
        alert_id = runtime.identity(item, "id", "Alert lookup")
        detail, _ = api.request(
            "GET",
            f"/api/v1/alerts/{alert_id}",
            expected=200,
            label="Alert detail",
            token=session.access,
        )
        snapshots = detail.get("event_snapshots")
        if not isinstance(snapshots, list):
            raise CheckFailed("Alert detail: unexpected evidence shape")
        cited = []
        for snapshot in snapshots:
            event_id = snapshot.get("event_id") if isinstance(snapshot, dict) else None
            if event_id not in by_event:
                raise CheckFailed(f"{scenario.id}: alert evidence cites a log from elsewhere")
            cited.append(by_event[event_id])
        match = next(
            (
                expected
                for expected in remaining
                if expected.rule_id == item.get("rule_id") and set(expected.evidence) == set(cited)
            ),
            None,
        )
        if match is None:
            raise CheckFailed(
                f"{scenario.id}: {item.get('rule_id')} cites {sorted(cited)}, not the expected logs"
            )
        if set(cited) & set(scenario.silent):
            raise CheckFailed(f"{scenario.id}: a negative-control log produced an alert")
        remaining.remove(match)


def check_incidents(
    api: Requester, session: Session, outcome: Outcome, items: list[dict[str, Any]]
) -> list[str]:
    scenario = outcome.scenario
    if len(items) != scenario.incidents:
        raise CheckFailed(f"{scenario.id}: expected {scenario.incidents} case(s), got {len(items)}")
    case_alerts = {
        runtime.identity(item, "id", "Alert lookup")
        for item in outcome.alerts
        if item.get("severity") in CASE_SEVERITIES
    }
    linked: set[str] = set()
    ids = []
    for incident in items:
        incident_id = runtime.identity(incident, "id", "Incident lookup")
        ids.append(incident_id)
        detail, _ = api.request(
            "GET",
            f"/api/v1/incidents/{incident_id}",
            expected=200,
            label="Incident detail",
            token=session.access,
        )
        related = detail.get("related_alerts")
        if not isinstance(related, list):
            raise CheckFailed("Incident detail: unexpected response shape")
        linked.update(str(item.get("id")) for item in related if isinstance(item, dict))
    if linked != case_alerts:
        raise CheckFailed(
            f"{scenario.id}: cases are not linked to exactly the High/Critical alerts"
        )
    return sorted(ids)


def check_duplicates(api: Requester, outcome: Outcome, wait: Callable[..., Any]) -> None:
    scenario = outcome.scenario
    count = len(scenario.events)
    # 1. A transport retry: same key, same body, same receipt.
    again = send(api, outcome.token, outcome.payload, outcome.key, "Repeated request")
    if again.get("batch_id") != outcome.batch_id:
        raise CheckFailed(f"{scenario.id}: a retry with the same Idempotency-Key made a new batch")
    # 2. The same logs in a new request: every log is a duplicate of the same event.
    second = send(api, outcome.token, outcome.payload, uuid4().hex, "Repeated logs")
    if (second.get("created_count"), second.get("duplicate_count")) != (0, count):
        raise CheckFailed(f"{scenario.id}: repeated logs were not all reported as duplicates")
    outcome.duplicate_batch_id = runtime.identity(second, "batch_id", "Repeated logs")
    repeated = wait(
        lambda: batch_records(api, outcome.token, outcome.duplicate_batch_id, count),
        f"{scenario.id}: the repeated batch did not settle",
    )
    if set(repeated.values()) != set(outcome.events.values()):
        raise CheckFailed(f"{scenario.id}: repeated logs resolved to different events")
    # 3. Known source_event_id with different content: rejected, nothing stored.
    changed = deepcopy(outcome.payload)
    changed["events"] = changed["events"][:1]
    changed["events"][0]["timestamp"] = (
        datetime.fromisoformat(changed["events"][0]["timestamp"].replace("Z", "+00:00"))
        + timedelta(seconds=1)
    ).isoformat()
    try:
        api.request(
            "POST",
            "/api/v1/events",
            expected=202,
            label="Changed log with a known source_event_id",
            token=outcome.token,
            payload=changed,
            headers={"Idempotency-Key": uuid4().hex},
        )
    except CheckFailed as error:
        if "HTTP 409" not in str(error):
            raise
    else:
        raise CheckFailed(f"{scenario.id}: a changed log with a known ID was accepted")


def run_scenarios(
    api: Requester,
    username: str,
    password: str,
    scenarios: list[Scenario],
    *,
    timeout: float = 300.0,
    settle: float = 8.0,
    interval: float = 3.0,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> list[Outcome]:
    session: Session | None = None
    outcomes = [Outcome(scenario) for scenario in scenarios]
    failure: CheckFailed | None = None

    def wait(probe: Callable[[], Any | None], message: str) -> Any:
        return start_here.wait_for(
            probe, timeout, message, interval=interval, clock=clock, sleep=sleep
        )

    try:
        session = start_here.login(api, username, password)
        # Send everything first, so the correlation buffer runs once for all scenarios.
        for outcome in outcomes:
            create_source(api, session, outcome)
            outcome.payload, outcome.latest = build_payload(outcome.scenario, now())
            outcome.key = uuid4().hex
            receipt = send(api, outcome.token, outcome.payload, outcome.key, "Send scenario logs")
            count = len(outcome.scenario.events)
            if (receipt.get("created_count"), receipt.get("duplicate_count")) != (count, 0):
                raise CheckFailed(f"{outcome.scenario.id}: logs were not accepted as new events")
            outcome.batch_id = runtime.identity(receipt, "batch_id", "Send scenario logs")
        for outcome in outcomes:
            positions = wait(
                partial(
                    batch_records,
                    api,
                    outcome.token,
                    outcome.batch_id,
                    len(outcome.scenario.events),
                ),
                f"{outcome.scenario.id}: logs were not checked by the rules before the deadline",
            )
            outcome.events = {
                event["source_event_id"]: positions[str(index)]
                for index, event in enumerate(outcome.scenario.events)
            }
        # Live correlation closes a window 120 s after the newest log. Once the live
        # watermark passes every scenario log, every rule had its chance to fire.
        latest = max(outcome.latest for outcome in outcomes if outcome.latest is not None)

        def correlated() -> bool | None:
            refresh_if_needed()
            mark = live_watermark(api, session)
            return True if mark is not None and mark >= latest else None

        last_refresh = [clock()]

        def refresh_if_needed() -> None:
            assert session is not None
            if clock() - last_refresh[0] > 60:
                start_here.refresh(api, session)
                last_refresh[0] = clock()

        wait(correlated, "Live correlation did not reach the scenario logs before the deadline")
        sleep(settle)
        for outcome in outcomes:
            refresh_if_needed()
            outcome.alerts = start_here.alerts_for(api, session, outcome.source_id)
            check_alerts(api, session, outcome, outcome.alerts)
            cases = start_here.incidents_for(api, session, outcome.dataset_id)
            outcome.incident_ids = check_incidents(api, session, outcome, cases)
        for outcome in outcomes:
            refresh_if_needed()
            check_duplicates(api, outcome, wait)
        # Give detector, correlator and case automation time to react, if they would.
        sleep(settle)
        start_here.refresh(api, session)
        last_refresh[0] = clock()
        for outcome in outcomes:
            alerts = start_here.alerts_for(api, session, outcome.source_id)
            cases = start_here.incidents_for(api, session, outcome.dataset_id)
            if sorted(str(a.get("id")) for a in alerts) != sorted(
                str(a.get("id")) for a in outcome.alerts
            ):
                raise CheckFailed(f"{outcome.scenario.id}: duplicates changed the alerts")
            if sorted(str(c.get("id")) for c in cases) != outcome.incident_ids:
                raise CheckFailed(f"{outcome.scenario.id}: duplicates changed the cases")
    except CheckFailed as error:
        failure = error
    finally:
        problems: list[str] = []
        if session is not None:
            try:
                start_here.refresh(api, session)
            except CheckFailed as error:
                problems.append(str(error))
            for outcome in outcomes:
                if not outcome.source_id:
                    continue
                try:
                    _, headers = api.request(
                        "GET",
                        f"/api/v1/sources/{outcome.source_id}",
                        expected=200,
                        label="Scenario source inspection",
                        token=session.access,
                    )
                    api.request(
                        "PATCH",
                        f"/api/v1/sources/{outcome.source_id}",
                        expected=200,
                        label="Scenario source disable",
                        token=session.access,
                        payload={"enabled": False},
                        headers={"If-Match": headers.get("etag", "")},
                    )
                except CheckFailed as error:
                    problems.append(str(error))
            try:
                api.request(
                    "POST",
                    "/api/v1/auth/logout",
                    expected=204,
                    label="Scenario session logout",
                    headers={"Origin": api.public_origin, "X-CSRF-Token": session.csrf},
                )
            except CheckFailed as error:
                problems.append(str(error))
        if problems:
            message = "Scenario cleanup failed: " + "; ".join(problems)
            failure = CheckFailed(f"{failure}; {message}" if failure else message)
    if failure is not None:
        raise failure
    return outcomes


def report(outcomes: list[Outcome], panel: str) -> str:
    lines = [f"PASS: {len(outcomes)} synthetic scenarios on the real API"]
    for outcome in outcomes:
        scenario = outcome.scenario
        alerts = ", ".join(
            f"{item.get('rule_id')} ({item.get('severity')})"
            for item in sorted(outcome.alerts, key=lambda a: str(a.get("rule_id")))
        )
        lines.append(f"  {scenario.id}")
        lines.append(f"    logs       {len(scenario.events)} sent, {len(scenario.silent)} silent")
        lines.append(f"    alerts     {alerts or 'none, as expected'}")
        lines.append(f"    cases      {len(outcome.incident_ids)}")
        lines.append(
            "    duplicates same key = same batch; "
            f"{len(scenario.events)} repeated logs = duplicates; changed log = 409"
        )
    lines.append(f"Open {panel}/ and review Alerty and Incydenty.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", "--base-url", type=runtime.origin, default="http://localhost:8080")
    parser.add_argument("--origin", type=runtime.origin, help="AEGIS_PUBLIC_ORIGIN, if different")
    parser.add_argument("--username", help="Existing Admin username")
    parser.add_argument("--password-stdin", action="store_true", help="Read a piped password")
    parser.add_argument(
        "--scenario", action="append", help="Run only this scenario id (repeatable)"
    )
    parser.add_argument("--scenarios-dir", type=Path, default=SCENARIOS, help=argparse.SUPPRESS)
    parser.add_argument("--list", action="store_true", help="List scenarios and exit")
    parser.add_argument("--timeout", type=int, default=300, choices=range(1, 901), metavar="1..900")
    args = parser.parse_args(argv)
    try:
        scenarios = load_scenarios(args.scenarios_dir, args.scenario)
        if args.list:
            for scenario in scenarios:
                print(f"{scenario.id}: {scenario.title}")
            return 0
        api = runtime.Api(args.url, args.origin or args.url)
        runtime.check_ready(api)
        username, password = runtime.read_credentials(args)
        outcomes = run_scenarios(api, username, password, scenarios, timeout=args.timeout)
        print(report(outcomes, args.origin or args.url))
        return 0
    except CheckFailed as error:
        print(f"FAIL: {error}", file=sys.stderr)
    except getpass.GetPassWarning:
        print("FAIL: use a secure terminal or AEGIS_CHECK_PASSWORD", file=sys.stderr)
    except (EOFError, KeyboardInterrupt):
        print("Scenarios cancelled", file=sys.stderr)
    except Exception:  # noqa: BLE001 - never echo tokens, cookies or bodies
        print(
            "FAIL: scenarios could not complete; verify configuration and services", file=sys.stderr
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
