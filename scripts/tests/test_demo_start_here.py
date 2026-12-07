"""Stdlib tests for the one-command Start here demo against a simulated API."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from scripts import demo_start_here as demo

SOURCE_ID = "58a7f271-5ec7-44bb-8e1c-45c7064fcfa9"
DATASET_ID = "7a0d2f1e-3b54-4c6e-9f10-2a6b7c8d9e01"
EVENT_ID = "eaee64b8-de75-421c-af5d-cb27dd4bbfca"
ALERT_ID = "1f6f1c9a-5a0e-4b8f-8f2e-3c4d5e6f7a80"
INCIDENT_IDS = ["b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e", "c3d4e5f6-a7b8-4c9d-8e0f-2a3b4c5d6e7f"]
SECOND_ALERT = "d4e5f6a7-b8c9-4d0e-9f1a-3b4c5d6e7f80"
TOKEN = "aegis_ingest_" + "a" * 43
PASSWORD = "private-demo-password"


class FakeApi:
    """Mimics the endpoints used by the demo, including source-scoped duplicates."""

    public_origin = "http://localhost:8080"

    def __init__(
        self, *, dedupe: bool = True, pending_polls: int = 2, case_on_repeat: bool = False
    ) -> None:
        self.dedupe = dedupe
        self.case_on_repeat = case_on_repeat
        self.pending_polls = pending_polls
        self.seen: set[str] = set()
        self.batches: dict[str, str] = {}
        self.alerts: list[dict[str, Any]] = []
        self.incidents: list[str] = []
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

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
            assert kwargs["payload"]["source_types"] == ["windows_auth"]
            source = {"id": SOURCE_ID, "dataset_id": DATASET_ID}
            return {"source": source, "credential": {"token": TOKEN}}, {}
        if route == ("POST", "/api/v1/events"):
            assert kwargs["token"] == TOKEN
            source_event = kwargs["payload"]["events"][0]["source_event_id"]
            duplicate = self.dedupe and source_event in self.seen
            self.seen.add(source_event)
            batch = INCIDENT_IDS[0][:-4] + f"{len(self.batches):04d}"
            self.batches[batch] = "pending"
            if not duplicate:
                number = len(self.alerts)
                alert_id = ALERT_ID if number == 0 else SECOND_ALERT
                self.alerts.insert(
                    0,
                    {
                        "id": alert_id,
                        "rule_id": demo.RULE_ID,
                        "event_id": EVENT_ID,
                        "severity": "high",
                    },
                )
                self.incidents.insert(0, INCIDENT_IDS[number])
            elif self.case_on_repeat:
                self.incidents.insert(0, INCIDENT_IDS[1])
            return {
                "batch_id": batch,
                "created_count": int(not duplicate),
                "duplicate_count": int(duplicate),
            }, {}
        if method == "GET" and url.path.startswith("/api/v1/events/batches/"):
            if self.pending_polls:
                self.pending_polls -= 1
                return {"records": [{"state": "pending", "detection_state": None}]}, {}
            record = {
                "state": "staged",
                "pipeline_state": "projected",
                "detection_state": "processed",
                "event_id": EVENT_ID,
            }
            return {"records": [record]}, {}
        if route == ("GET", "/api/v1/alerts"):
            assert query["source_id"] == [SOURCE_ID]
            return {"items": self.alerts}, {}
        if route == ("GET", "/api/v1/incidents"):
            assert query["dataset_id"] == [DATASET_ID]
            return {"items": [{"id": item} for item in self.incidents]}, {}
        if method == "GET" and url.path.startswith("/api/v1/incidents/"):
            return {"related_alerts": [{"id": ALERT_ID}]}, {}
        if route == ("GET", f"/api/v1/sources/{SOURCE_ID}"):
            return {}, {"etag": '"2"'}
        if route == ("PATCH", f"/api/v1/sources/{SOURCE_ID}"):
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


def run(api: FakeApi) -> demo.Result:
    clock = Clock()
    sample = demo.load_fixture(demo.FIXTURE)
    return demo.run_demo(api, "admin", PASSWORD, sample, timeout=30, clock=clock, sleep=clock.sleep)


class DemoTests(unittest.TestCase):
    def test_repository_sample_is_the_start_here_fixture(self) -> None:
        sample = demo.load_fixture(demo.FIXTURE)
        self.assertEqual(sample["events"][0]["raw_event"]["EventID"], 4732)

    def test_reports_ids_and_one_case_after_the_repeat(self) -> None:
        api = FakeApi()
        result = run(api)
        self.assertEqual(
            (result.event_id, result.alert_id, result.incident_id),
            (EVENT_ID, ALERT_ID, INCIDENT_IDS[0]),
        )
        self.assertEqual((result.alerts_after_repeat, result.incidents_after_repeat), (1, 1))
        sends = [call for call in api.calls if call[:2] == ("POST", "/api/v1/events")]
        self.assertEqual(len(sends), 2)
        keys = {call[2]["headers"]["Idempotency-Key"] for call in sends}
        self.assertEqual(len(keys), 2, "the repeat must be a new request, not a replayed key")
        text = demo.report(result, "http://localhost:8080")
        for value in (EVENT_ID, ALERT_ID, INCIDENT_IDS[0]):
            self.assertIn(value, text)
        self.assertNotIn(PASSWORD, text)
        self.assertNotIn(TOKEN, text)

    def test_fails_when_the_repeat_opens_a_second_case(self) -> None:
        api = FakeApi(dedupe=False)
        with self.assertRaisesRegex(demo.CheckFailed, "duplicate"):
            run(api)
        # The source is still disabled and the session closed after a failure.
        self.assertIn(("PATCH", f"/api/v1/sources/{SOURCE_ID}"), [c[:2] for c in api.calls])
        self.assertEqual(api.calls[-1][:2], ("POST", "/api/v1/auth/logout"))

    def test_fails_when_a_recognised_duplicate_still_opens_a_case(self) -> None:
        with self.assertRaisesRegex(demo.CheckFailed, "1 alert\\(s\\), 2 case"):
            run(FakeApi(case_on_repeat=True))

    def test_times_out_when_processing_never_finishes(self) -> None:
        api = FakeApi(pending_polls=10_000)
        with self.assertRaisesRegex(demo.CheckFailed, "checked by the rules"):
            run(api)
        self.assertEqual(api.calls[-1][:2], ("POST", "/api/v1/auth/logout"))

    def test_rejects_a_sample_for_another_source_type(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.json"
            path.write_text(json.dumps({"events": [{"source_type": "linux_auth"}]}))
            with self.assertRaises(demo.CheckFailed):
                demo.load_fixture(path)

    def test_cli_failure_does_not_echo_secrets(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = demo.main(["--url", "http://127.0.0.1:9", "--timeout", "1"])
        self.assertEqual(code, 1)
        self.assertIn("FAIL", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
