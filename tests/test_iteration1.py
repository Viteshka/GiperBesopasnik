import io
import json
import threading
import unittest
import zipfile
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from unittest.mock import Mock
from http.server import ThreadingHTTPServer
from github_repo import parse_github_repository, run_github_scanners
from sast import run_sast
from web_app import SecurityWebHandler


class IterationOneTests(unittest.TestCase):
    def test_scanners_share_one_download_and_cleanup(self):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            archive.writestr("repo/app.py", "eval(value)")
            archive.comment = b"a" * 40
        opener = Mock(side_effect=lambda *a, **k: io.BytesIO(data.getvalue()))
        roots = []
        def scanner(path):
            roots.append(path)
            self.assertTrue((path / "app.py").exists())
            return run_sast(path)
        results = run_github_scanners(
            parse_github_repository("https://github.com/example/project"),
            1, [scanner, scanner], opener=opener)
        self.assertEqual(opener.call_count, 1)
        self.assertEqual(len(results), 2)
        import hashlib
        self.assertEqual(results[0].metadata["archive_sha256"], hashlib.sha256(data.getvalue()).hexdigest())
        self.assertEqual(results[0].metadata["archive_sha256"], results[1].metadata["archive_sha256"])
        self.assertGreaterEqual(results[0].metadata["duration_seconds"], 0)
        self.assertEqual(results[0].metadata["commit_sha"], "a" * 40)
        self.assertEqual(roots[0], roots[1])
        self.assertFalse(roots[0].exists())
        from report import build_report
        self.assertEqual(build_report({}, [], results)["summary"]["files_checked"], 1)
        self.assertEqual(results[0].checked_files, ["https://github.com/example/project:app.py"])
        self.assertEqual(results[0].findings[0]["target"],
                         "https://github.com/example/project:app.py")

    def test_invalid_engine_types_return_json(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), SecurityWebHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for engine in ([], {}, None, 1):
                with self.subTest(engine=engine):
                    body = json.dumps({"repository_url": "https://github.com/example/project",
                                       "engine": engine}).encode()
                    request = Request(f"http://127.0.0.1:{server.server_port}/api/analyze",
                                      data=body, headers={"Content-Type": "application/json"})
                    with self.assertRaises(HTTPError) as caught:
                        urlopen(request, timeout=3)
                    with caught.exception as response:
                        self.assertEqual(response.code, 400)
                        self.assertEqual(json.load(response)["error"], "INVALID_ENGINE")
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
