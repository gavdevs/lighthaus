import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lighthaus.tubehaus import TubeHausClient, TubeHausError, TubeHausResponse


class FakeTubeHaus:
    """In-process stdlib stub serving canned Invidious-shaped JSON."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        self.failures: list[int] = []
        self.redirect_to: str | None = None
        self.delay = 0.0
        self.payload: object = {"ok": True}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                pass

            def do_GET(self):
                outer.requests.append((self.command, self.path, dict(self.headers)))
                if outer.delay:
                    time.sleep(outer.delay)
                if outer.redirect_to is not None:
                    self.send_response(302)
                    self.send_header("Location", outer.redirect_to)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if outer.failures:
                    status = outer.failures.pop(0)
                    body = b'{"error":"upstream detail that must not leak"}'
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = json.dumps(outer.payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class TubeHausClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakeTubeHaus()
        self.addCleanup(self.fake.close)

    def test_get_json_and_query_params(self) -> None:
        self.fake.payload = {"title": "Video", "videoId": "dQw4w9WgXcQ"}
        client = TubeHausClient(self.fake.url, backoff=0)
        payload = client.get_json("/api/v1/videos/dQw4w9WgXcQ", {"region": "US", "x": None})
        self.assertEqual(payload, {"title": "Video", "videoId": "dQw4w9WgXcQ"})
        method, path, headers = self.fake.requests[0]
        self.assertEqual(method, "GET")
        self.assertEqual(path, "/api/v1/videos/dQw4w9WgXcQ?region=US")
        self.assertIn("application/json", headers.get("Accept", ""))
        self.assertNotIn("Authorization", headers)

    def test_auth_header_hook_is_optional(self) -> None:
        client = TubeHausClient(
            self.fake.url, auth_header="Bearer future-token", backoff=0
        )
        client.get_json("/api/v1/channels/UC_x5XG1OV2P6uZZ5FSM9Ttw")
        _, _, headers = self.fake.requests[0]
        self.assertEqual(headers.get("Authorization"), "Bearer future-token")

    def test_bounded_retries_on_5xx(self) -> None:
        self.fake.failures = [503, 502]
        client = TubeHausClient(self.fake.url, max_retries=2, backoff=0)
        payload = client.get_json("/api/v1/stats")
        self.assertEqual(payload, {"ok": True})
        self.assertEqual(len(self.fake.requests), 3)

    def test_retry_budget_is_bounded(self) -> None:
        self.fake.failures = [500, 500, 500, 500, 500]
        client = TubeHausClient(self.fake.url, max_retries=2, backoff=0)
        with self.assertRaises(TubeHausError) as context:
            client.get_json("/api/v1/stats")
        self.assertEqual(len(self.fake.requests), 3)
        self.assertEqual(context.exception.status, 500)
        text = str(context.exception)
        self.assertNotIn(self.fake.url, text)
        self.assertNotIn("upstream detail", text)
        self.assertNotIn("127.0.0.1", text)

    def test_404_is_not_retried(self) -> None:
        self.fake.failures = [404]
        client = TubeHausClient(self.fake.url, max_retries=3, backoff=0)
        with self.assertRaises(TubeHausError) as context:
            client.get_json("/api/v1/videos/missing")
        self.assertEqual(len(self.fake.requests), 1)
        self.assertEqual(context.exception.status, 404)
        self.assertNotIn("upstream detail", str(context.exception))

    def test_timeout_is_sanitized(self) -> None:
        self.fake.delay = 0.4
        client = TubeHausClient(
            self.fake.url, timeout=0.05, max_retries=1, backoff=0
        )
        with self.assertRaises(TubeHausError):
            client.get_json("/api/v1/stats")
        self.assertLessEqual(len(self.fake.requests), 2)
        try:
            client.get_json("/api/v1/stats")
        except TubeHausError as exc:
            self.assertNotIn(self.fake.url, str(exc))
            self.assertNotIn("127.0.0.1", str(exc))
            self.assertIsNone(exc.__cause__)

    def test_invalid_json_is_rejected(self) -> None:
        client = TubeHausClient(self.fake.url, backoff=0)
        self.fake.payload = "not-an-object"
        data = client.get_json("/api/v1/stats")
        self.assertEqual(data, "not-an-object")
        with self.assertRaises(TubeHausError) as context:
            TubeHausResponse(status=200, body=b"<html>nope</html>").json()
        self.assertNotIn("<html>", str(context.exception))

    def test_invalid_json_error_does_not_retain_upstream_body(self) -> None:
        body = b"<html>secret-upstream-body</html>"
        with self.assertRaises(TubeHausError) as context:
            TubeHausResponse(status=200, body=body).json()
        exc = context.exception
        self.assertNotIn("secret-upstream-body", str(exc))
        self.assertIsNone(exc.__cause__)
        self.assertIsNone(exc.__context__)
        self.assertFalse(hasattr(exc, "doc"))

    def test_http_error_and_unreachable_errors_do_not_retain_url_context(self) -> None:
        self.fake.failures = [500]
        client = TubeHausClient(self.fake.url, max_retries=0, backoff=0)
        with self.assertRaises(TubeHausError) as context:
            client.get_json("/api/v1/stats")
        exc = context.exception
        self.assertEqual(exc.status, 500)
        self.assertIsNone(exc.__cause__)
        self.assertIsNone(exc.__context__)
        self.assertNotIn("127.0.0.1", repr(exc))

        unreachable = TubeHausClient(
            "http://127.0.0.1:1", timeout=0.2, max_retries=0, backoff=0
        )
        with self.assertRaises(TubeHausError) as context:
            unreachable.get_json("/api/v1/stats")
        exc = context.exception
        self.assertIsNone(exc.__cause__)
        self.assertIsNone(exc.__context__)
        self.assertNotIn("127.0.0.1", repr(exc))

    def test_path_traversal_and_off_origin_paths_rejected(self) -> None:
        client = TubeHausClient(self.fake.url, backoff=0)
        for bad in (
            "api/v1/stats",
            "//evil.example/api/v1/stats",
            "http://evil.example/api/v1/stats",
            "/api/v1/stats\r\nX-Injected: 1",
        ):
            with self.assertRaises(ValueError, msg=bad):
                client.request(bad)
        self.assertEqual(self.fake.requests, [])

    def test_off_origin_redirect_refused(self) -> None:
        self.fake.redirect_to = "http://evil.example/steal"
        client = TubeHausClient(self.fake.url, max_retries=0, backoff=0)
        with self.assertRaises(TubeHausError) as context:
            client.get_json("/api/v1/stats")
        self.assertNotIn("evil.example", str(context.exception))
        self.assertIsNone(context.exception.__cause__)
        self.assertIsNone(context.exception.__context__)

    def test_constructor_validates_base_url(self) -> None:
        for bad in (
            "tubehaus:3000",
            "ftp://tubehaus",
            "http://user:pass@tubehaus",
            "http://tubehaus/?q=1",
            "http://tubehaus/#frag",
        ):
            with self.assertRaises(ValueError, msg=bad):
                TubeHausClient(bad)

    def test_unreachable_upstream_is_sanitized(self) -> None:
        client = TubeHausClient("http://127.0.0.1:1", timeout=0.2, max_retries=0, backoff=0)
        with self.assertRaises(TubeHausError) as context:
            client.get_json("/api/v1/stats")
        self.assertNotIn("127.0.0.1", str(context.exception))
        self.assertNotIn("http://", str(context.exception))


if __name__ == "__main__":
    unittest.main()
