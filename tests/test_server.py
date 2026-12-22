import http.client
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "builder"))

from shellstream.payload_server import make_server


class PayloadServerTest(unittest.TestCase):
    def setUp(self):
        self.payload = b"SSP1" + bytes(range(64))
        self.server = make_server(
            "127.0.0.1",
            0,
            "/payload.bin",
            self.payload,
            required_header=("X-Token", "s3cret"),
            quiet=True,
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def _request(self, method, path, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.request(method, path, headers=headers or {})
            response = connection.getresponse()
            body = response.read()
            return response.status, dict(response.getheaders()), body
        finally:
            connection.close()

    def test_requires_header(self):
        status, _, _ = self._request("GET", "/payload.bin")
        self.assertEqual(status, 404)
        status, _, _ = self._request(
            "GET", "/payload.bin", {"X-Token": "wrong"}
        )
        self.assertEqual(status, 404)

    def test_serves_with_header(self):
        status, headers, body = self._request(
            "GET", "/payload.bin", {"X-Token": "s3cret"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, self.payload)
        self.assertEqual(headers["Content-Length"], str(len(self.payload)))
        self.assertEqual(headers["Content-Type"], "application/octet-stream")

    def test_query_string_is_ignored(self):
        status, _, body = self._request(
            "GET", "/payload.bin?cache=1", {"X-Token": "s3cret"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, self.payload)

    def test_unknown_path_is_404(self):
        status, _, _ = self._request(
            "GET", "/other.bin", {"X-Token": "s3cret"}
        )
        self.assertEqual(status, 404)

    def test_head_request(self):
        status, headers, body = self._request(
            "HEAD", "/payload.bin", {"X-Token": "s3cret"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertEqual(headers["Content-Length"], str(len(self.payload)))

    def test_no_header_configuration(self):
        server = make_server("127.0.0.1", 0, "/p", b"abc", quiet=True)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            connection.request("GET", "/p")
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read(), b"abc")
            connection.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_make_server_validation(self):
        with self.assertRaises(ValueError):
            make_server("127.0.0.1", 0, "no-slash", b"abc")
        with self.assertRaises(ValueError):
            make_server("127.0.0.1", 0, "/p", b"")


if __name__ == "__main__":
    unittest.main()
