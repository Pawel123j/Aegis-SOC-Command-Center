"""Run the README "Start here" demo against the real local API in one command.

It signs in as an existing Admin, creates a new `windows_auth` source, sends the
synthetic Windows 4732 sample from demo/fixtures, waits for processing and prints
the event, alert and incident identifiers. It then sends the same sample to the same
source again and confirms that the duplicate did not create a second alert or case.

Only Python's standard library is needed. Supply --username and the secure password
prompt, --password-stdin, or AEGIS_CHECK_USERNAME/AEGIS_CHECK_PASSWORD. No secret is
printed. The alert, case and source stay in the panel for review; the source is
disabled at the end so its ingest token cannot be used again.
"""

from __future__ import annotations

import argparse
import getpass
import json
import re
import sys
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

try:  # Run as `python scripts/demo_start_here.py`.
    import check_runtime as runtime
except ModuleNotFoundError:  # Imported as `scripts.demo_start_here` by the tests.
    from scripts import check_runtime as runtime  # type: ignore[import-not-found,no-redef]

CheckFailed = runtime.CheckFailed
ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "demo/fixtures/windows-local-admin-4732.json"
RULE_ID = "windows-local-admin-member-added"
SOURCE_TYPE = "windows_auth"
MAX_FIXTURE_BYTES = 65536


# The real client is runtime.Api; tests pass a stand-in with the same request().
Requester = Any


@dataclass
class Session:
    access: str
    csrf: str


@dataclass
class Result:
    source_id: str
    batch_id: str
    event_id: str
    alert_id: str
    alert_severity: str
    incident_id: str
    duplicate_batch_id: str
    alerts_after_repeat: int
    incidents_after_repeat: int


def load_fixture(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
    except OSError:
        raise CheckFailed(f"Demo sample not found: {path}") from None
    if len(raw) > MAX_FIXTURE_BYTES:
        raise CheckFailed("Demo sample exceeds the size limit")
    try:
        body = json.loads(raw)
    except (ValueError, UnicodeError):
        raise CheckFailed("Demo sample is not valid JSON") from None
    events = body.get("events") if isinstance(body, dict) else None
    if (
        not isinstance(events, list)
        or len(events) != 1
        or not isinstance(events[0], dict)
        or events[0].get("source_type") != SOURCE_TYPE
    ):
        raise CheckFailed("Demo sample must be a batch with one windows_auth event")
    sample: dict[str, Any] = body
    return sample


def login(api: Requester, username: str, password: str) -> Session:
    preauth, _ = api.request("GET", "/api/v1/auth/csrf", expected=200, label="Pre-auth CSRF")
    tokens, _ = api.request(
        "POST",
        "/api/v1/auth/login",
        expected=200,
        label="Admin login",
        payload={"username": username, "password": password},
        headers={
            "Origin": api.public_origin,
            "X-CSRF-Token": runtime.text_field(preauth, "csrf_token", "Pre-auth CSRF"),
        },
    )
    session = Session(
        runtime.text_field(tokens, "access_token", "Admin login"),
        runtime.text_field(tokens, "csrf_token", "Admin login"),
    )
    profile, _ = api.request(
        "GET", "/api/v1/auth/me", expected=200, label="Admin identity", token=session.access
    )
    if profile.get("role") != "admin":
        raise CheckFailed("The demo creates a log source and requires an Admin account")
    return session


def refresh(api: Requester, session: Session) -> None:
    body, _ = api.request(
        "POST",
        "/api/v1/auth/refresh",
        expected=200,
        label="Demo session refresh",
        headers={"Origin": api.public_origin, "X-CSRF-Token": session.csrf},
    )
    session.access = runtime.text_field(body, "access_token", "Demo session refresh")
    session.csrf = runtime.text_field(body, "csrf_token", "Demo session refresh")


def wait_for(
    probe: Callable[[], Any | None],
    timeout: float,
    message: str,
    *,
    interval: float = 1.0,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> Any:
    deadline = clock() + timeout
    while True:
        found = probe()
        if found is not None:
            return found
        if clock() >= deadline:
            raise CheckFailed(message)
        sleep(interval)


def send(api: Requester, token: str, sample: dict[str, Any], key: str) -> dict[str, Any]:
    receipt, _ = api.request(
        "POST",
        "/api/v1/events",
        expected=202,
        label="Send Windows 4732 sample",
        token=token,
        payload=sample,
        headers={"Idempotency-Key": key},
    )
    result: dict[str, Any] = receipt
    return result


def batch_processed(api: Requester, token: str, batch_id: str) -> Callable[[], str | None]:
    path = f"/api/v1/events/batches/{batch_id}"

    def probe() -> str | None:
        status, _ = api.request("GET", path, expected=200, label="Processing status", token=token)
        records = status.get("records")
        if not isinstance(records, list) or len(records) != 1 or not isinstance(records[0], dict):
            raise CheckFailed("Processing status: unexpected receipt records")
        record = records[0]
        if record.get("state") == "quarantined" or record.get("pipeline_state") in {
            "quarantined",
            "projection_failed",
        }:
            raise CheckFailed("The sample entered quarantine; check relay, worker and processor")
        if record.get("detection_state") == "processed":
            return runtime.identity(record, "event_id", "Processed event")
        return None

    return probe


def alerts_for(api: Requester, session: Session, source_id: str) -> list[dict[str, Any]]:
    query = urllib.parse.urlencode({"source_id": source_id, "limit": 10})
    body, _ = api.request(
        "GET", f"/api/v1/alerts?{query}", expected=200, label="Alert lookup", token=session.access
    )
    items = body.get("items")
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise CheckFailed("Alert lookup: unexpected response shape")
    return items


def incidents_for(api: Requester, session: Session, dataset_id: str) -> list[dict[str, Any]]:
    query = urllib.parse.urlencode({"dataset_id": dataset_id, "limit": 10})
    body, _ = api.request(
        "GET",
        f"/api/v1/incidents?{query}",
        expected=200,
        label="Incident lookup",
        token=session.access,
    )
    items = body.get("items")
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise CheckFailed("Incident lookup: unexpected response shape")
    return items


def run_demo(
    api: Requester,
    username: str,
    password: str,
    sample: dict[str, Any],
    *,
    timeout: float = 120.0,
    settle: float = 6.0,
    interval: float = 1.0,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> Result:
    session: Session | None = None
    source_id: str | None = None
    failure: CheckFailed | None = None
    result: Result | None = None
    try:
        session = login(api, username, password)
        created, _ = api.request(
            "POST",
            "/api/v1/sources",
            expected=201,
            label="Demo source creation",
            token=session.access,
            payload={
                "name": f"start-here-demo-{uuid4().hex[:12]}",
                "source_types": [SOURCE_TYPE],
                "timezone": "UTC",
            },
        )
        source, credential = created.get("source"), created.get("credential")
        if not isinstance(source, dict) or not isinstance(credential, dict):
            raise CheckFailed("Demo source creation: unexpected response shape")
        source_id = runtime.identity(source, "id", "Demo source creation")
        dataset_id = runtime.identity(source, "dataset_id", "Demo source creation")
        token = runtime.text_field(credential, "token", "Demo source creation")
        if not re.fullmatch(r"aegis_ingest_[A-Za-z0-9_-]{43}", token):
            raise CheckFailed("Demo source creation: invalid credential shape")

        first = send(api, token, sample, uuid4().hex)
        if (first.get("created_count"), first.get("duplicate_count")) != (1, 0):
            raise CheckFailed("First send was not accepted as one new event")
        batch_id = runtime.identity(first, "batch_id", "First send")

        def wait(probe: Callable[[], Any | None], message: str) -> Any:
            return wait_for(probe, timeout, message, interval=interval, clock=clock, sleep=sleep)

        event_id = wait(
            batch_processed(api, token, batch_id),
            "The sample was not checked by the rules before the deadline",
        )

        def one_alert() -> dict[str, Any] | None:
            items = alerts_for(api, session, source_id)
            return items[0] if items else None

        alert = wait(one_alert, "No alert appeared for the sample")
        alert_id = runtime.identity(alert, "id", "Alert lookup")
        if alert.get("rule_id") != RULE_ID or alert.get("event_id") != event_id:
            raise CheckFailed("The alert did not come from the expected rule and event")

        def one_incident() -> dict[str, Any] | None:
            items = incidents_for(api, session, dataset_id)
            return items[0] if items else None

        incident = wait(one_incident, "The High alert did not open a case")
        incident_id = runtime.identity(incident, "id", "Incident lookup")
        detail, _ = api.request(
            "GET",
            f"/api/v1/incidents/{incident_id}",
            expected=200,
            label="Incident detail",
            token=session.access,
        )
        related = detail.get("related_alerts")
        if not isinstance(related, list) or [
            item.get("id") for item in related if isinstance(item, dict)
        ] != [alert_id]:
            raise CheckFailed("The case is not linked to exactly the demo alert")

        # Same sample, same source, new request: the source event id is the identity.
        second = send(api, token, sample, uuid4().hex)
        if (second.get("created_count"), second.get("duplicate_count")) != (0, 1):
            raise CheckFailed("The repeated sample was not recognised as a duplicate")
        duplicate_batch_id = runtime.identity(second, "batch_id", "Repeated send")
        repeated_event = wait(
            batch_processed(api, token, duplicate_batch_id),
            "The repeated sample status did not settle",
        )
        if repeated_event != event_id:
            raise CheckFailed("The repeated sample resolved to a different event")
        # Give detector, correlator and case automation time to react, if they would.
        sleep(settle)
        refresh(api, session)
        alerts = alerts_for(api, session, source_id)
        incidents = incidents_for(api, session, dataset_id)
        if len(alerts) != 1 or len(incidents) != 1 or incidents[0].get("id") != incident_id:
            raise CheckFailed(
                f"Repeat created extra records: {len(alerts)} alert(s), {len(incidents)} case(s)"
            )
        result = Result(
            source_id=source_id,
            batch_id=batch_id,
            event_id=event_id,
            alert_id=alert_id,
            alert_severity=str(alert.get("severity")),
            incident_id=incident_id,
            duplicate_batch_id=duplicate_batch_id,
            alerts_after_repeat=len(alerts),
            incidents_after_repeat=len(incidents),
        )
    except CheckFailed as error:
        failure = error
    finally:
        problems: list[str] = []
        if session is not None:
            if source_id is not None:
                try:
                    refresh(api, session)
                    _, headers = api.request(
                        "GET",
                        f"/api/v1/sources/{source_id}",
                        expected=200,
                        label="Demo source inspection",
                        token=session.access,
                    )
                    api.request(
                        "PATCH",
                        f"/api/v1/sources/{source_id}",
                        expected=200,
                        label="Demo source disable",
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
                    label="Demo session logout",
                    headers={"Origin": api.public_origin, "X-CSRF-Token": session.csrf},
                )
            except CheckFailed as error:
                problems.append(str(error))
        if problems:
            message = "Demo cleanup failed: " + "; ".join(problems)
            failure = CheckFailed(f"{failure}; {message}" if failure else message)
    if failure is not None:
        raise failure
    assert result is not None
    return result


def report(result: Result, panel: str) -> str:
    return "\n".join(
        [
            "PASS: Start here demo on the real API",
            f"  source     {result.source_id} (windows_auth, disabled after the run)",
            f"  event      {result.event_id} (batch {result.batch_id})",
            f"  alert      {result.alert_id} ({result.alert_severity}, {RULE_ID})",
            f"  incident   {result.incident_id} (opened automatically)",
            f"  repeat     batch {result.duplicate_batch_id}: duplicate of the same event; "
            f"{result.alerts_after_repeat} alert and {result.incidents_after_repeat} case "
            "for this source",
            f"Open {panel}/ and review Alerty and Incydenty.",
        ]
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", "--base-url", type=runtime.origin, default="http://localhost:8080")
    parser.add_argument("--origin", type=runtime.origin, help="AEGIS_PUBLIC_ORIGIN, if different")
    parser.add_argument("--username", help="Existing Admin username")
    parser.add_argument("--password-stdin", action="store_true", help="Read a piped password")
    parser.add_argument("--sample", type=Path, default=FIXTURE, help=argparse.SUPPRESS)
    parser.add_argument("--timeout", type=int, default=120, choices=range(1, 601), metavar="1..600")
    args = parser.parse_args(argv)
    try:
        sample = load_fixture(args.sample)
        api = runtime.Api(args.url, args.origin or args.url)
        runtime.check_ready(api)
        username, password = runtime.read_credentials(args)
        result = run_demo(api, username, password, sample, timeout=args.timeout)
        print(report(result, args.origin or args.url))
        return 0
    except CheckFailed as error:
        print(f"FAIL: {error}", file=sys.stderr)
    except getpass.GetPassWarning:
        print("FAIL: use a secure terminal or AEGIS_CHECK_PASSWORD", file=sys.stderr)
    except (EOFError, KeyboardInterrupt):
        print("Demo cancelled", file=sys.stderr)
    except Exception:  # noqa: BLE001 - never echo tokens, cookies or bodies
        print("FAIL: demo could not complete; verify configuration and services", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
