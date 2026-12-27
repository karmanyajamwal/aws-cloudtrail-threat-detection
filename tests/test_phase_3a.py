"""Offline behavior tests for the CloudTrail Lambda handlers."""

import importlib.util
import json
import os
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

LAMBDAS = Path(__file__).resolve().parents[1] / "lambdas"


def load_handler(name):
    spec = importlib.util.spec_from_file_location(name, LAMBDAS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def login():
    return {
        "eventID": "00000000-0000-4000-8000-000000000001",
        "eventTime": "2025-01-01T09:00:00Z",
        "eventName": "ConsoleLogin",
        "userIdentity": {"type": "Root"},
        "sourceIPAddress": "192.0.2.1",
        "additionalEventData": {"MFAUsed": "Yes"},
        "awsRegion": "us-east-1",
    }


def row(index, *, root=False):
    return {
        "pk": f"event-{index}",
        "eventTime": "2025-01-01T09:00:00Z",
        "eventName": "ConsoleLogin",
        "sourceIP": f"192.0.2.{index}",
        "userType": "Root" if root else "IAMUser",
        "isRoot": int(root),
        "scored": 0,
        "score": None,
    }


class CloudTrailTests(unittest.TestCase):
    def setUp(self):
        self.rows = {}
        self.table = Mock(spec=["scan", "put_item"])
        self.table.put_item.side_effect = self.store
        self.table.scan.side_effect = self.unscored
        self.s3 = Mock(spec=["put_object"])
        self.sns = Mock(spec=["publish"])
        sdk = Mock(spec=["client", "resource"])
        sdk.resource.return_value.Table.return_value = self.table
        sdk.client.side_effect = {"s3": self.s3, "sns": self.sns}.__getitem__
        env = {"TABLE_NAME": "offline-events", "RAW_BUCKET": "offline-raw",
               "SNS_TOPIC": "offline-alerts"}
        # Both modules initialize AWS clients and read configuration at import.
        with patch.dict(sys.modules, {"boto3": sdk}), patch.dict(os.environ, env, clear=True):
            self.ingest = load_handler("lambda_ingest")
            self.detect = load_handler("lambda_detect")

    def store(self, *, Item, **kwargs):
        self.rows[Item["pk"]] = deepcopy(Item)
        return {}

    def unscored(self, **kwargs):
        # A read must not change stored state until the handler writes it back.
        return {"Items": [deepcopy(r) for r in self.rows.values() if r["scored"] == 0]}

    def test_eventbridge_normalization_and_archive(self):
        event = login()
        result = self.ingest.handler({"detail": deepcopy(event)}, None)
        self.assertEqual(result["stored"], 1)
        self.s3.put_object.assert_called_once()
        self.assertEqual(json.loads(self.s3.put_object.call_args.kwargs["Body"]), event)
        self.assertEqual(len(self.rows), 1)
        saved = next(iter(self.rows.values()))
        self.assertEqual(saved["sourceIP"], event["sourceIPAddress"])
        self.assertEqual(saved["eventName"], "ConsoleLogin")
        self.assertEqual(saved["mfaUsed"], "Yes")
        self.assertEqual(saved["isRoot"], 1)
        self.assertEqual(saved["scored"], 0)

    def test_direct_cloudtrail_records(self):
        result = self.ingest.handler({"Records": [login()]}, None)
        self.assertEqual(result["stored"], 1)
        self.assertEqual(len(self.rows), 1)
        self.assertEqual(next(iter(self.rows.values()))["eventName"], "ConsoleLogin")

    def test_replay_keeps_one_record_and_its_processing_state(self):
        self.ingest.handler({"detail": login()}, None)
        self.assertEqual(len(self.rows), 1)
        key = next(iter(self.rows))
        self.rows[key]["scored"] = 1
        self.ingest.handler({"detail": login()}, None)
        self.assertEqual(len(self.rows), 1, "Replay created a second record")
        self.assertEqual(self.rows[key]["scored"], 1, "Replay reopened a processed event")

    def test_empty_filtered_page_with_cursor(self):
        cursor = {"pk": "previous"}
        self.table.scan.side_effect = [
            {"Items": [], "LastEvaluatedKey": cursor},
            {"Items": [row(1)]},
        ]
        result = self.detect.handler({}, None)
        self.assertEqual(result["scored"], 1)
        self.assertEqual(self.table.scan.call_args_list[1].kwargs["ExclusiveStartKey"], cursor)
        self.assertEqual(self.rows["event-1"]["scored"], 1)

    def check_root_login(self, other_logins):
        # Proposed policy: one root console login warrants review regardless of batch size.
        self.store(Item=row(1, root=True))
        for index in range(2, other_logins + 2):
            self.store(Item=row(index))
        result = self.detect.handler({}, None)
        self.assertEqual(result["alerts"], 1)
        self.sns.publish.assert_called_once()
        message = self.sns.publish.call_args.kwargs["Message"]
        self.assertRegex(message, r"\b192\.0\.2\.1\b")

    def test_root_login_alone(self):
        self.check_root_login(0)

    def test_root_login_with_24_same_hour_iam_logins(self):
        self.check_root_login(24)

    def test_failed_publish_can_be_retried(self):
        self.store(Item=row(1))
        self.detect.THRESHOLD = -1  # Force an alert independently of the root policy.
        self.sns.publish.side_effect = [RuntimeError("offline SNS failure"), {"MessageId": "ok"}]
        with self.assertRaisesRegex(RuntimeError, "offline SNS failure"):
            self.detect.handler({}, None)
        first_state = self.rows["event-1"]["scored"]
        self.detect.handler({}, None)
        self.assertEqual(self.sns.publish.call_count, 2,
                         f"Publication was lost after first write set scored={first_state}")
        self.assertEqual(self.rows["event-1"]["scored"], 1)


if __name__ == "__main__":
    unittest.main()
