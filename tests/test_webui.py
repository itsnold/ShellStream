import base64
import http.client
import json
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "builder"))

from shellstream.webui import BuilderHandler, BuilderHTTPServer

HAS_MINGW = shutil.which("x86_64-w64-mingw32-g++") is not None


class WebUITest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.builds_dir = Path(self.temp_dir.name) / "builds"
        self.builds_dir.mkdir()
        self.server = BuilderHTTPServer(
            ("127.0.0.1", 0), BuilderHandler, self.builds_dir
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
        self.temp_dir.cleanup()

    def _request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        try:
            request_headers = dict(headers or {})
            if body is not None and "Content-Type" not in request_headers:
                request_headers["Content-Type"] = "application/json"
            connection.request(method, path, body=body, headers=request_headers)
            response = connection.getresponse()
            data = response.read()
            return response.status, dict(response.getheaders()), data
        finally:
            connection.close()

    def test_index_page(self):
        status, headers, body = self._request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["Content-Type"])
        text = body.decode("utf-8")
        self.assertIn("ShellStream", text)
        self.assertIn("Encrypt &amp; Build Loader", text)

    def test_download_validation(self):
        status, _, _ = self._request("GET", "/download/aaaaaaaaaaaa/loader.exe")
        self.assertEqual(status, 404)
        status, _, _ = self._request(
            "GET", "/download/aaaaaaaaaaaa/..%2F..%2Fetc%2Fpasswd"
        )
        self.assertEqual(status, 404)
        status, _, _ = self._request("GET", "/download/not-an-id/loader.exe")
        self.assertEqual(status, 404)

    def test_invalid_requests(self):
        status, _, body = self._request("POST", "/api/build", body=b"not json")
        self.assertEqual(status, 400)
        payload = json.loads(body)
        self.assertFalse(payload["ok"])

        status, _, body = self._request(
            "POST",
            "/api/build",
            body=json.dumps({"shellcode_b64": "", "host": "example.com"}).encode(),
        )
        self.assertEqual(status, 400)
        self.assertFalse(json.loads(body)["ok"])

        status, _, body = self._request(
            "POST",
            "/api/build",
            body=json.dumps(
                {
                    "shellcode_b64": base64.b64encode(b"\xc3").decode(),
                    "host": "bad host",
                }
            ).encode(),
        )
        self.assertEqual(status, 400)
        self.assertIn("host", json.loads(body)["error"])

    @unittest.skipUnless(HAS_MINGW, "MinGW-w64 compiler not installed")
    def test_full_web_build(self):
        request_payload = {
            "shellcode_b64": base64.b64encode(b"\x90\x90\xc3").decode(),
            "host": "127.0.0.1",
            "port": 8080,
            "path": "/payload.bin",
            "https": False,
            "encryption": "aes",
            "method": "thread",
            "retry_delay": 5,
            "max_attempts": 0,
        }
        status, _, body = self._request(
            "POST", "/api/build", body=json.dumps(request_payload).encode()
        )
        self.assertEqual(status, 200, body)
        response = json.loads(body)
        self.assertTrue(response["ok"])
        self.assertEqual(response["id"], response["id"].lower())
        self.assertEqual(len(response["id"]), 12)
        names = {entry["name"] for entry in response["files"]}
        self.assertEqual(names, {"loader.exe", "payload.bin", "build.json"})
        self.assertIn("serve_command", response)
        self.assertNotIn("key", response["manifest"]["config"])

        for entry in response["files"]:
            status, _, data = self._request("GET", entry["url"])
            self.assertEqual(status, 200)
            self.assertEqual(len(data), entry["size"])
            if entry["name"] == "loader.exe":
                self.assertEqual(data[:2], b"MZ")
            elif entry["name"] == "payload.bin":
                self.assertEqual(data[:4], b"SSP1")


if __name__ == "__main__":
    unittest.main()
