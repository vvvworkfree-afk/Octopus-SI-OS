import base64
import copy
import hashlib
import hmac
import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

os.environ.setdefault("OCTOPUS_INTERFACE_ID", "world_cloudflare_os")
os.environ.setdefault("OCTOPUS_INTERFACE_DIR", str(ROOT))
os.environ.setdefault("OCTOPUS_VAR_DIR", tempfile.mkdtemp())
os.environ.setdefault("OCTOPUS_MOVEMENTS_JSONL", os.devnull)
os.environ.setdefault("OCTOPUS_BLOBS_DIR", tempfile.mkdtemp())

import cloudflare_os_life as life
from octopus_content_hash import octopus_content_hash


SECRET = "test-shared-secret"
MARK = "artifact.digest.verified"
RUN = "run_home"
CHECKPOINT = "cp_deliver"
PAYLOAD = b"%PDF-1.7 verified deliverable"


def hex_of(payload):
    return octopus_content_hash(payload)


def mark_row(seq, content, run=RUN, subject=CHECKPOINT, epoch=0, name=MARK, content_as_list=True):
    evidence_content = list(bytes.fromhex(content)) if content_as_list else content
    return {
        "seq": seq,
        "kind": {"MarkOutcomeAdmitted": name},
        "from": {"Interface": "world_verifier_gate"},
        "to": {"Interface": "system_room"},
        "artifact": {"id": "deliverable.pdf", "content": evidence_content},
        "invocation_metadata": {
            "name": name,
            "subject": subject,
            "run": run,
            "run_epoch": epoch,
            "class": "success",
            "evidence": {"id": "deliverable.pdf", "content": evidence_content},
            "verifier": "artifact_digest",
        },
    }


def outbound_row(seq, content, run=RUN, checkpoint=CHECKPOINT, epoch=0):
    return {
        "seq": seq,
        "kind": "InterfaceOutbound",
        "from": {"Interface": "system_worker_operator_home"},
        "to": {"Interface": "world_cloudflare_os"},
        "artifact": {"id": "deliverable.pdf", "content": content},
        "invocation_metadata": {
            "runtime": {
                "run": run,
                "ee": "ee_existence",
                "worker": "system_worker_operator_home",
                "checkpoint": checkpoint,
                "interface": "world_cloudflare_os",
                "epoch": epoch,
            }
        },
    }


class Recorder:
    def __init__(self, statuses=None):
        self.statuses = list(statuses or [])
        self.calls = []

    def __call__(self, delivery_id, body):
        self.calls.append((delivery_id, body))
        return self.statuses.pop(0) if self.statuses else 200


class LedgerFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.blobs = self.tmp / "blobs"
        self.blobs.mkdir()
        self.ledger = self.tmp / "movements.jsonl"
        self.ledger.write_bytes(b"")
        self.state = self.tmp / "state" / "cloudflare-os-state.json"
        self.config = life.load_config()
        self.config["retry_backoff_seconds"] = 0.001
        self.config["retry_backoff_cap_seconds"] = 0.01
        self.sleep = mock.patch.object(life.time, "sleep", lambda _seconds: None)
        self.sleep.start()
        self.addCleanup(self.sleep.stop)

    def store_blob(self, payload=PAYLOAD):
        content = hex_of(payload)
        (self.blobs / content).write_bytes(payload)
        return content

    def append(self, *rows):
        with self.ledger.open("ab") as handle:
            for row in rows:
                handle.write((json.dumps(row) + "\n").encode("utf-8"))

    def channel(self, sender=None):
        return life.CloudflareOSChannel(self.config, SECRET, str(self.blobs), str(self.ledger), str(self.state), sender=sender)


class ConfigTests(unittest.TestCase):
    def test_shipped_descriptor_is_valid(self):
        config = life.load_config()
        self.assertEqual(config["secret_env"], "CLOUDFLARE_OS_DELIVERY_SECRET")
        self.assertIn(MARK, config["required_marks"])

    def test_plain_http_is_refused_outside_loopback(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            descriptor = json.loads((ROOT / "interface.json").read_text(encoding="utf-8"))
            descriptor["interface_driver_config"]["endpoint_url"] = "http://example.com/deliveries"
            json.dump(descriptor, handle)
        self.addCleanup(os.unlink, handle.name)
        with self.assertRaises(life.ConfigError):
            life.load_config(handle.name)

    def test_credentials_in_url_are_refused(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            descriptor = json.loads((ROOT / "interface.json").read_text(encoding="utf-8"))
            descriptor["interface_driver_config"]["endpoint_url"] = "https://user:pw@example.com/deliveries"
            json.dump(descriptor, handle)
        self.addCleanup(os.unlink, handle.name)
        with self.assertRaises(life.ConfigError):
            life.load_config(handle.name)


class DeliveryTests(LedgerFixture):
    def test_verified_artifact_is_delivered_once(self):
        content = self.store_blob()
        self.append(mark_row(1, content), outbound_row(2, list(bytes.fromhex(content))))
        recorder = Recorder()
        channel = self.channel(recorder)
        channel.scan()
        channel.scan()

        self.assertEqual(len(recorder.calls), 1)
        delivery_id, body = recorder.calls[0]
        envelope = json.loads(body)
        self.assertEqual(envelope["schema"], life.SCHEMA)
        self.assertEqual(envelope["delivery_id"], delivery_id)
        self.assertEqual(envelope["source"], {"interface": "world_cloudflare_os", "run": RUN, "checkpoint": CHECKPOINT, "epoch": 0})
        self.assertEqual(envelope["verified_by"], {"mark": MARK})
        self.assertEqual(envelope["artifact"]["content_hash"], content)
        self.assertEqual(base64.b64decode(envelope["artifact"]["payload_base64"]), PAYLOAD)

    def test_outbound_without_admitted_mark_is_not_sent(self):
        content = self.store_blob()
        self.append(outbound_row(1, content))
        recorder = Recorder()
        self.channel(recorder).scan()
        self.assertEqual(recorder.calls, [])

    def test_mark_for_other_content_checkpoint_run_or_epoch_does_not_count(self):
        content = self.store_blob()
        other = hex_of(b"something else")
        self.append(
            mark_row(1, other),
            mark_row(2, content, subject="cp_other"),
            mark_row(3, content, run="run_other"),
            mark_row(4, content, epoch=1),
            outbound_row(5, content),
        )
        recorder = Recorder()
        self.channel(recorder).scan()
        self.assertEqual(recorder.calls, [])

    def test_mark_outside_required_marks_does_not_count(self):
        content = self.store_blob()
        self.append(mark_row(1, content, name="coder.build.ok"), outbound_row(2, content))
        recorder = Recorder()
        self.channel(recorder).scan()
        self.assertEqual(recorder.calls, [])

    def test_mark_with_hex_evidence_content_is_accepted(self):
        content = self.store_blob()
        self.append(mark_row(1, content, content_as_list=False), outbound_row(2, content))
        recorder = Recorder()
        self.channel(recorder).scan()
        self.assertEqual(len(recorder.calls), 1)

    def test_tampered_blob_is_not_sent(self):
        content = self.store_blob()
        (self.blobs / content).write_bytes(b"swapped after verification")
        self.append(mark_row(1, content), outbound_row(2, content))
        recorder = Recorder()
        self.channel(recorder).scan()
        self.assertEqual(recorder.calls, [])

    def test_oversized_payload_is_not_sent(self):
        content = self.store_blob(PAYLOAD)
        self.config["max_payload_bytes"] = 4
        self.append(mark_row(1, content), outbound_row(2, content))
        recorder = Recorder()
        self.channel(recorder).scan()
        self.assertEqual(recorder.calls, [])

    def test_transient_failure_is_retried_until_delivered(self):
        content = self.store_blob()
        self.append(mark_row(1, content), outbound_row(2, content))
        recorder = Recorder(statuses=[503, 429, 200])
        self.channel(recorder).scan()
        self.assertEqual(len(recorder.calls), 3)
        self.assertEqual(len({delivery_id for delivery_id, _ in recorder.calls}), 1)

    def test_receiver_refusal_is_not_retried(self):
        content = self.store_blob()
        self.append(mark_row(1, content), outbound_row(2, content))
        recorder = Recorder(statuses=[422])
        channel = self.channel(recorder)
        channel.scan()
        channel.scan()
        self.assertEqual(len(recorder.calls), 1)
        self.assertEqual(list(channel.state["settled"].values()), ["refused"])

    def test_state_survives_restart_without_resending(self):
        content = self.store_blob()
        self.append(mark_row(1, content), outbound_row(2, content))
        first = Recorder()
        self.channel(first).scan()
        second = Recorder()
        self.channel(second).scan()
        self.assertEqual(len(first.calls), 1)
        self.assertEqual(second.calls, [])

    def test_bootstrap_does_not_send_history(self):
        content = self.store_blob()
        self.append(mark_row(1, content), outbound_row(2, content))
        recorder = Recorder()
        channel = self.channel(recorder)
        channel.bootstrap()
        channel.scan()
        self.assertEqual(recorder.calls, [])

    def test_mark_from_history_admits_a_later_outbound(self):
        content = self.store_blob()
        self.append(mark_row(1, content))
        recorder = Recorder()
        channel = self.channel(recorder)
        channel.bootstrap()
        self.append(outbound_row(2, content))
        channel.scan()
        self.assertEqual(len(recorder.calls), 1)


class HttpTests(LedgerFixture):
    def serve(self, status=200, record=None):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers["Content-Length"])
                body = self.rfile.read(length)
                if record is not None:
                    record.append((self.path, dict(self.headers), body))
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_address[1]}/gatekeeper/octopus/deliveries"

    def test_signed_request_reaches_receiver_over_http(self):
        content = self.store_blob()
        self.append(mark_row(1, content), outbound_row(2, content))
        received = []
        self.config["endpoint_url"] = self.serve(200, received)
        self.channel().scan()

        self.assertEqual(len(received), 1)
        path, headers, body = received[0]
        self.assertEqual(path, "/gatekeeper/octopus/deliveries")
        self.assertEqual(headers["Content-Type"], "application/json")
        self.assertEqual(headers["X-Octopus-Interface"], "world_cloudflare_os")
        delivery_id = json.loads(body)["delivery_id"]
        self.assertEqual(headers["Idempotency-Key"], delivery_id)
        message = headers["X-Octopus-Timestamp"].encode("ascii") + b"." + body
        expected = hmac.new(SECRET.encode("utf-8"), message, hashlib.sha256).hexdigest()
        self.assertEqual(headers["X-Octopus-Signature"], f"v1={expected}")

    def test_redirect_is_not_followed_and_counts_as_refusal(self):
        content = self.store_blob()
        self.append(mark_row(1, content), outbound_row(2, content))

        class Redirect(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9/elsewhere")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.config["endpoint_url"] = f"http://127.0.0.1:{server.server_address[1]}/deliveries"
        channel = self.channel()
        channel.scan()
        self.assertEqual(list(channel.state["settled"].values()), ["refused"])


if __name__ == "__main__":
    unittest.main()
