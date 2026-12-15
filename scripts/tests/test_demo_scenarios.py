"""Stdlib tests for the synthetic scenario runner against a simulated API."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from scripts import demo_scenarios as runner

NOW = datetime(2026, 12, 14, 12, 0, 0, tzinfo=UTC)
PASSWORD = "private-scenario-password"


def uid(*parts: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "/".join(parts)))


class FakeApi:
    """Simulates the pipeline: each source's alerts follow its scenario manifest."""

    public_origin = "http://localhost:8080"

    def __init__(
        self,
        scenarios: list[runner.Scenario],
        *,
        dedupe: bool = True,
        alert_on_repeat: bool = False,
        accept_changed: bool = False,
        alert_on_silent: bool = False,
        watermark_after: int = 1,
    ) -> None:
        self.scenarios = {s.id: s for s in scenarios}
        self.dedupe = dedupe
        self.alert_on_repeat = alert_on_repeat
        self.accept_changed = accept_changed
        self.alert_on_silent = alert_on_silent
        self.watermark_polls = watermark_after
        self.sources: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def source_by_token(self, token: str) -> dict[str, Any]:
        return next(s for s in self.sources.values() if s["token"] == token)

    def emit(self, source: dict[str, Any], suffix: str = "") -> None:
        scenario: runner.Scenario = source["scenario"]
        for number, expected in enumerate(scenario.alerts):
            evidence = list(expected.evidence)
            if self.alert_on_silent and scenario.silent:
                evidence.append(scenario.silent[0])
            alert_id = uid(source["id"], "alert", str(number), suffix)
            source["alerts"].insert(
                0,
                {
                    "id": alert_id,
                    "rule_id": expected.rule_id,
                    "severity": expected.severity,
                    "detection_type": expected.detection_type,
                    "evidence": [uid(source["id"], log) for log in evidence],
                },
            )
            if expected.severity in runner.CASE_SEVERITIES:
                source["incidents"].insert(0, {"id": uid(alert_id, "case"), "alert": alert_id})

    def request(
        self, method: str, path: str, **kwargs: Any
    ) -> tuple[dict[str, Any], dict[str, str]]:
        self.calls.append((method, path, kwargs))
        url = urlsplit(path)
        query = parse_qs(url.query)
        route = (method, url.path)
        if route == ("GET", "/api/v1/auth/csrf"):
            return {"csrf_token": "pre"}, {}
        if route == ("POST", "/api/v1/auth/login"):
            return {"access_token": "access", "csrf_token": "csrf"}, {}
        if route == ("POST", "/api/v1/auth/refresh"):
            return {"access_token": "access2", "csrf_token": "csrf2"}, {}
        if route == ("GET", "/api/v1/auth/me"):
            return {"role": "admin"}, {}
        if route == ("POST", "/api/v1/sources"):
            name = kwargs["payload"]["name"]
            scenario = next(s for key, s in self.scenarios.items() if f"-{key}-" in name)
            assert kwargs["payload"]["source_types"] == list(scenario.source_types)
            source_id = uid(name)
            self.sources[source_id] = {
                "id": source_id,
                "dataset": uid(name, "dataset"),
                "token": "aegis_ingest_" + source_id.replace("-", "")[:32].ljust(43, "x"),
                "scenario": scenario,
                "seen": {},
                "keys": {},
                "batches": {},
                "alerts": [],
                "incidents": [],
            }
            source = self.sources[source_id]
            body = {"id": source_id, "dataset_id": source["dataset"]}
            return {"source": body, "credential": {"token": source["token"]}}, {}
        if route == ("POST", "/api/v1/events"):
            source = self.source_by_token(kwargs["token"])
            key = kwargs["headers"]["Idempotency-Key"]
            payload = kwargs["payload"]
            if key in source["keys"]:
                return source["keys"][key], {}
            created = duplicates = 0
            ids = []
            for event in payload["events"]:
                known = source["seen"].get(event["source_event_id"])
                if known is not None and known != event and not self.accept_changed:
                    raise runner.CheckFailed(f"{kwargs['label']}: HTTP 409")
                if known is not None and self.dedupe:
                    duplicates += 1
                else:
                    created += 1
                    source["seen"][event["source_event_id"]] = event
                ids.append(uid(source["id"], event["source_event_id"]))
            batch_id = uid(source["id"], "batch", key)
            source["batches"][batch_id] = ids
            if not source["alerts"]:
                self.emit(source)
            elif self.alert_on_repeat or created:
                self.emit(source, key)
            receipt = {
                "batch_id": batch_id,
                "created_count": created,
                "duplicate_count": duplicates,
            }
            source["keys"][key] = receipt
            return receipt, {}
        if method == "GET" and url.path.startswith("/api/v1/events/batches/"):
            batch_id = url.path.rsplit("/", 1)[1]
            source = self.source_by_token(kwargs["token"])
            records = [
                {"state": "staged", "detection_state": "processed", "event_id": event_id}
                for event_id in source["batches"][batch_id]
            ]
            return {"records": records}, {}
        if route == ("GET", "/api/v1/correlations/status"):
            if self.watermark_polls:
                self.watermark_polls -= 1
                return {"scopes": [{"namespace": "live", "watermark": None}]}, {}
            mark = (NOW + timedelta(minutes=5)).isoformat()
            return {"scopes": [{"namespace": "live", "watermark": mark}]}, {}
        if route == ("GET", "/api/v1/alerts"):
            source = self.sources[query["source_id"][0]]
            items = [{k: v for k, v in a.items() if k != "evidence"} for a in source["alerts"]]
            return {"items": items}, {}
        if method == "GET" and url.path.startswith("/api/v1/alerts/"):
            alert_id = url.path.rsplit("/", 1)[1]
            alert = next(
                a for s in self.sources.values() for a in s["alerts"] if a["id"] == alert_id
            )
            return {"event_snapshots": [{"event_id": e} for e in alert["evidence"]]}, {}
        if route == ("GET", "/api/v1/incidents"):
            source = next(
                s for s in self.sources.values() if s["dataset"] == query["dataset_id"][0]
            )
            return {"items": [{"id": item["id"]} for item in source["incidents"]]}, {}
        if method == "GET" and url.path.startswith("/api/v1/incidents/"):
            incident_id = url.path.rsplit("/", 1)[1]
            case = next(
                c for s in self.sources.values() for c in s["incidents"] if c["id"] == incident_id
            )
            return {"related_alerts": [{"id": case["alert"]}]}, {}
        if method == "GET" and url.path.startswith("/api/v1/sources/"):
            return {}, {"etag": '"2"'}
        if method == "PATCH" and url.path.startswith("/api/v1/sources/"):
            assert kwargs["payload"] == {"enabled": False}
            self.sources[url.path.rsplit("/", 1)[1]]["disabled"] = True
            return {}, {}
        if route == ("POST", "/api/v1/auth/logout"):
            return {}, {}
        raise AssertionError(f"unexpected call {method} {path}")


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def run(api: FakeApi, scenarios: list[runner.Scenario]) -> list[runner.Outcome]:
    clock = Clock()
    return runner.run_scenarios(
        api,
        "admin",
        PASSWORD,
        scenarios,
        timeout=600,
        clock=clock,
        sleep=clock.sleep,
        now=lambda: NOW,
    )


def manifest(**changes: Any) -> dict[str, Any]:
    body = json.loads((runner.SCENARIOS / "01-windows-new-local-admin.json").read_text("utf-8"))
    body.update(changes)
    return body


class ScenarioFileTests(unittest.TestCase):
    def test_repository_scenarios_are_valid_and_cover_the_whole_path(self) -> None:
        scenarios = runner.load_scenarios(runner.SCENARIOS)
        self.assertGreaterEqual(len(scenarios), 5)
        kinds = {alert.detection_type for s in scenarios for alert in s.alerts}
        self.assertEqual(kinds, {"single_event", "correlation"})
        # At least one case-opening, one alert-without-case and one silent scenario.
        self.assertTrue(any(s.incidents for s in scenarios))
        self.assertTrue(any(s.alerts and not s.incidents for s in scenarios))
        self.assertTrue(any(not s.alerts for s in scenarios))
        self.assertTrue(all(s.silent for s in scenarios), "every scenario has a negative control")

    def assert_rejected(self, body: dict[str, Any], message: str) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bad.json"
            path.write_text(json.dumps(body), "utf-8")
            with self.assertRaisesRegex(runner.CheckFailed, message):
                runner.parse_scenario(path)

    def test_rejects_public_addresses(self) -> None:
        body = manifest()
        body["events"][0]["raw_event"]["EventData"]["IpAddress"] = "8.8.8.8"
        self.assert_rejected(body, "documentation or private")

    def test_rejects_unknown_evidence_and_wrong_case_count(self) -> None:
        body = manifest()
        body["expected"]["alerts"][0]["evidence"] = ["missing-log"]
        self.assert_rejected(body, "unknown log")
        body = manifest()
        body["expected"]["incidents"] = 0
        self.assert_rejected(body, "High/Critical")

    def test_rejects_offsets_outside_the_live_correlation_window(self) -> None:
        body = manifest()
        body["events"][0]["offset_seconds"] = -600
        self.assert_rejected(body, "offset_seconds")

    def test_rejects_a_log_that_is_both_evidence_and_silent(self) -> None:
        body = manifest()
        body["expected"]["silent"] = ["scn1-4732-admins"]
        self.assert_rejected(body, "both evidence and silent")

    def test_payload_is_stamped_relative_to_now(self) -> None:
        scenario = next(
            s for s in runner.load_scenarios(runner.SCENARIOS) if s.id == "linux-sudo-root-shell"
        )
        payload, latest = runner.build_payload(scenario, NOW)
        first = payload["events"][0]
        self.assertEqual(first["timestamp"], "2026-12-14T11:59:00Z")
        self.assertTrue(first["raw_event"].startswith("Dec 14 11:59:00 app-demo-01 sudo["))
        self.assertEqual(latest, NOW - timedelta(seconds=55))
        self.assertNotIn("{syslog_time}", json.dumps(payload))


class RunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scenarios = runner.load_scenarios(runner.SCENARIOS)

    def test_passes_and_reports_every_scenario_without_secrets(self) -> None:
        api = FakeApi(self.scenarios)
        outcomes = run(api, self.scenarios)
        self.assertEqual([o.scenario.id for o in outcomes], [s.id for s in self.scenarios])
        for outcome in outcomes:
            self.assertEqual(len(outcome.incident_ids), outcome.scenario.incidents)
        text = runner.report(outcomes, "http://localhost:8080")
        self.assertIn(f"PASS: {len(self.scenarios)} synthetic scenarios", text)
        self.assertNotIn(PASSWORD, text)
        for source in api.sources.values():
            self.assertNotIn(source["token"], text)
            self.assertTrue(source.get("disabled"), "every scenario source is disabled")
        keys = [
            call[2]["headers"]["Idempotency-Key"]
            for call in api.calls
            if call[:2] == ("POST", "/api/v1/events")
        ]
        # Per scenario: first send, same-key retry, new-key repeat, changed log.
        self.assertEqual(len(keys), 4 * len(self.scenarios))
        self.assertEqual(api.calls[-1][:2], ("POST", "/api/v1/auth/logout"))

    def test_waits_for_the_live_correlation_watermark(self) -> None:
        api = FakeApi(self.scenarios, watermark_after=5)
        run(api, self.scenarios)
        polls = [c for c in api.calls if c[1] == "/api/v1/correlations/status"]
        self.assertEqual(len(polls), 6)

    def test_fails_when_duplicates_are_stored_as_new_events(self) -> None:
        api = FakeApi(self.scenarios, dedupe=False)
        with self.assertRaisesRegex(runner.CheckFailed, "duplicates"):
            run(api, self.scenarios)
        self.assertEqual(api.calls[-1][:2], ("POST", "/api/v1/auth/logout"))

    def test_fails_when_a_repeat_creates_extra_alerts(self) -> None:
        with self.assertRaisesRegex(runner.CheckFailed, "duplicates changed the alerts"):
            run(FakeApi(self.scenarios, alert_on_repeat=True), self.scenarios)

    def test_fails_when_a_changed_log_is_accepted(self) -> None:
        with self.assertRaisesRegex(runner.CheckFailed, "changed log with a known ID"):
            run(FakeApi(self.scenarios, accept_changed=True), self.scenarios)

    def test_fails_when_a_negative_control_alerts(self) -> None:
        with self.assertRaisesRegex(runner.CheckFailed, "not the expected logs"):
            run(FakeApi(self.scenarios, alert_on_silent=True), self.scenarios)

    def test_cli_lists_scenarios_and_fails_without_a_stack(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(runner.main(["--list"]), 0)
        self.assertIn("rdp-bruteforce-then-success", stdout.getvalue())
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = runner.main(["--url", "http://127.0.0.1:9", "--timeout", "1"])
        self.assertEqual(code, 1)
        self.assertIn("FAIL", stderr.getvalue())

    def test_unknown_scenario_is_an_error(self) -> None:
        with self.assertRaisesRegex(runner.CheckFailed, "Unknown scenario"):
            runner.load_scenarios(runner.SCENARIOS, ["nope"])


if __name__ == "__main__":
    unittest.main()
