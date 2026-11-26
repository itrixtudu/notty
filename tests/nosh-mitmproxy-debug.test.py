"""Recorder unit tests; run inside the project test container only."""

import copy
import gzip
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "nosh_mitmproxy_addon", Path(__file__).resolve().parents[1] / "scripts/nosh-mitmproxy-addon.py"
)
addon = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(addon)


class Flow:
    def __init__(self, identifier="flow-one", websocket=False):
        self.id = identifier
        self.metadata = {}
        self.request = SimpleNamespace(raw_content=None, timestamp_start=1.0, timestamp_end=1.1)
        self.response = SimpleNamespace(raw_content=None, timestamp_start=1.2, timestamp_end=1.3)
        self.client_conn = SimpleNamespace(peername=("10.0.0.2", 1000), timestamp_tls_setup=0.9)
        self.server_conn = SimpleNamespace(peername=("203.0.113.10", 443), sni="api.example.test")
        self.websocket = SimpleNamespace(messages=[]) if websocket else None
        self.error = None

    def copy(self):
        return copy.deepcopy(self)


class Writer:
    """Unit-test serializer; real native format requires the pinned image."""
    def __init__(self, target):
        self.target = target

    def add(self, flow):
        self.target.write((json.dumps({
            "id": flow.id, "request": flow.request.raw_content.hex(),
            "response": flow.response.raw_content.hex(), "metadata": flow.metadata,
            "messages": [message.content.hex() for message in flow.websocket.messages]
            if flow.websocket else [],
        }) + "\n").encode())


class Headers(dict):
    def items(self, multi=False):
        return super().items()


class StreamingInspectionTests(unittest.TestCase):
    def test_cross_chunk_compressed_utf8_discards_plaintext(self):
        marker = "café"
        rules = addon.inspection_rules([{"id": "found", "keyword": marker}])
        plain = ("x" * 65534 + marker * 2 + "private-body-sentinel").encode()
        wire = gzip.compress(plain)
        body = addon.InspectionBody({"content-type": "text/plain; charset=utf-8",
                                     "content-encoding": "gzip"}, rules)
        for byte in wire:
            body.feed(bytes([byte]))
            self.assertTrue(all(len(tail) < 5 for tail in body.tails))
        report = body.finish(True)
        self.assertEqual(report["digest"], addon.sha256(wire))
        self.assertEqual(report["bytes"], len(wire))
        self.assertEqual(report["scan"], {"bytes": len(plain), "status": "complete",
                                         "matches": [{"id": "found", "count": 2}]})
        self.assertNotIn(marker, json.dumps(report, ensure_ascii=False))
        self.assertNotIn("private-body-sentinel", json.dumps(report))
        self.assertFalse(body.tails)

    def test_scan_limit_is_independent_of_wire_hash_and_workload_delivery(self):
        rules = addon.inspection_rules([{"id": "overlap", "keyword": "aaa"}])
        with patch.object(addon, "DEBUG_MAX_BODY_BYTES", 8):
            body = addon.InspectionBody({"content-type": "text/event-stream"}, rules)
            for chunk in (b"aa", b"aaa", b"aaaaa"):
                body.feed(chunk)
        report = body.finish(True)
        self.assertEqual(report["scan"], {"bytes": 8, "status": "limit",
                                         "matches": [{"id": "overlap", "count": 2}]})
        self.assertTrue(report["complete"])
        self.assertEqual(report["digest"], addon.sha256(b"a" * 10))

    def test_decode_failures_unsupported_content_and_interruption(self):
        rules = addon.inspection_rules([{"id": "key", "keyword": "abc"}])
        for headers, chunk, complete, expected in (
            ({"content-type": "image/png"}, b"abc", True, "unsupported-content"),
            ({"content-type": "text/plain", "content-encoding": "br"}, b"abc", True, "unsupported-encoding"),
            ({"content-type": "text/plain"}, b"abc\xff", True, "decode-error"),
            ({"content-type": "text/plain"}, b"abc", False, "interrupted"),
        ):
            with self.subTest(expected=expected):
                body = addon.InspectionBody(headers, rules)
                body.feed(chunk)
                result = body.finish(complete)
                self.assertEqual(result["scan"]["status"], expected)
                self.assertEqual(result["complete"], complete)
                self.assertEqual(result["digest"], addon.sha256(chunk))


class DebugCaptureTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.flow_path = Path(self.directory.name) / "flows"
        self.log_path = Path(self.directory.name) / "debug"
        self.recorder = addon.NoshDebugCapture(
            self.flow_path.open("wb"), self.log_path.open("wb"), "dev"
        )
        self.writer = patch.object(addon, "mitm_io", SimpleNamespace(FlowWriter=Writer))
        self.writer.start()
        self.addCleanup(self.writer.stop)
        self.addCleanup(self.close_handles)

    def close_handles(self):
        for handle in (self.recorder.flow_file, self.recorder.log_file):
            if not handle.closed:
                handle.close()

    def records(self):
        return [json.loads(line) for line in self.log_path.read_text().splitlines()]

    def test_http_chunks_are_forwarded_unchanged_and_archive_preserves_bodies(self):
        flow = Flow()
        request = self.recorder.stream(flow, "request")
        response = self.recorder.stream(flow, "response")
        for chunk in (b'password=secret', b''):
            self.assertIs(request(chunk), chunk)
        for chunk in (b'data: first\n\n', b'data: second\n\n', b''):
            self.assertIs(response(chunk), chunk)
        self.assertIsNone(flow.response.raw_content)
        self.recorder.finish(flow)
        self.recorder.done()
        archived = json.loads(self.flow_path.read_text())
        self.assertEqual(bytes.fromhex(archived["request"]), b'password=secret')
        self.assertEqual(bytes.fromhex(archived["response"]), b'data: first\n\ndata: second\n\n')
        self.assertTrue(archived["metadata"]["nosh_debug_capture"]["inspectionOnly"])
        self.assertEqual(self.records()[0]["timing"]["responseStart"], 1.2)
        self.assertTrue(self.records()[-1]["complete"])

    def test_body_quota_truncates_recording_without_modifying_forwarded_stream(self):
        flow = Flow()
        with patch.object(addon, "DEBUG_MAX_BODY_BYTES", 8):
            response = self.recorder.stream(flow, "response")
            self.assertEqual(response(b'0123456789abcdef'), b'0123456789abcdef')
        self.recorder.finish(flow)
        self.recorder.done()
        archived = json.loads(self.flow_path.read_text())
        self.assertEqual(bytes.fromhex(archived["response"]), b'01234567')
        self.assertTrue(archived["metadata"]["nosh_debug_capture"]["truncated"])
        self.assertEqual(self.records()[-1]["truncatedFlows"], 1)
        self.assertFalse(self.records()[-1]["complete"])

    def test_shutdown_keeps_inflight_sse_prefix_and_marks_interruption(self):
        flow = Flow()
        flow.response.timestamp_end = None
        self.recorder.stream(flow, "response")(b'data: still open\n\n')
        self.recorder.done()
        self.assertIn("private-flow-interrupted", self.records()[-1]["issues"])
        self.assertTrue(self.records()[0]["interrupted"])
        self.assertEqual(self.recorder.active_bytes, 0)

    def test_early_response_finishes_partial_upload_without_retaining_later_chunks(self):
        flow = Flow()
        flow.request.timestamp_end = None
        forward = self.recorder.stream(flow, "request")
        forward(b'first')
        self.recorder.finish(flow)
        self.assertEqual(forward(b'later'), b'later')
        self.assertEqual(self.recorder.active_bytes, 0)
        self.recorder.done()
        self.assertTrue(self.records()[0]["interrupted"])
        self.assertEqual(bytes.fromhex(json.loads(self.flow_path.read_text())["request"]), b'first')

    def test_websocket_messages_remain_forwardable_and_storage_is_bounded(self):
        flow = Flow(websocket=True)
        with patch.object(addon, "DEBUG_MAX_BODY_BYTES", 4):
            for payload in (b'one', b'two', b'three'):
                message = SimpleNamespace(content=payload)
                flow.websocket.messages.append(message)
                self.recorder.websocket_message(flow)
                self.assertIs(flow.websocket.messages[-1], message)
                self.assertEqual(message.content, payload)
                self.assertEqual(len(flow.websocket.messages), 1)
        self.recorder.finish(flow)
        self.recorder.done()
        archived = json.loads(self.flow_path.read_text())
        self.assertEqual(archived["messages"], [b'one'.hex()])
        self.assertIn("private-websocket-truncated", self.records()[-1]["issues"])

    def test_active_flow_and_archive_quotas_do_not_fail_project_traffic(self):
        with patch.object(addon, "DEBUG_MAX_ACTIVE_FLOWS", 1):
            self.recorder.stream(Flow("one"), "response")(b'one')
            callback = self.recorder.stream(Flow("two"), "response")
            self.assertEqual(callback(b'two'), b'two')
        with patch.object(addon, "DEBUG_MAX_BYTES", 1):
            self.recorder.done()
        self.assertEqual(self.flow_path.stat().st_size, 0)
        self.assertEqual(self.records()[-1]["droppedFlows"], 2)
        self.assertFalse(self.records()[-1]["complete"])

    def test_bounded_serializer_rejects_overflow_before_modifying_buffer(self):
        target = addon.BoundedFlowBuffer(4)
        target.write(b'123')
        with self.assertRaises(ValueError):
            target.write(b'45')
        self.assertEqual(target.getvalue(), b'123')

    def test_redirect_counts_match_redirect_records_in_both_capture_purposes(self):
        for debug in (False, True):
            for status in (200, 302):
                evidence = addon.NoshHttpEvidence()
                evidence.run_id = "counter-test"
                evidence.mode = "observe"
                completed = []
                if debug:
                    evidence.debug = SimpleNamespace(finish=completed.append)
                emitted = []
                evidence._emit = emitted.append
                evidence._fatal = lambda _flow, message: self.fail(message)
                flow = Flow()
                flow.metadata["nosh_request_record"] = {"credentialed": False}
                flow.request.pretty_url = "https://api.example.test/start"
                flow.response.stream = True
                flow.response.status_code = status
                flow.response.headers = Headers({"location": "/next"} if status == 302 else {})
                evidence.response(flow)
                self.assertEqual(evidence.counts["responses"], 1)
                self.assertEqual(evidence.counts["redirects"], int(status == 302))
                self.assertEqual(sum(record["recordKind"] == "http-redirect" for record in emitted), int(status == 302))
                self.assertEqual(len(completed), int(debug))


if __name__ == "__main__":
    unittest.main()
