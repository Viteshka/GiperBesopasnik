"""Reproducible local checks against explicitly declared fixture expectations."""
import json
import threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from sast import run_sast
from dast import run_dast

EXPECTED = {
    "training": {"SAST001", "SAST004", "DAST001", "DAST003", "DAST004", "DAST007"},
    "validation": {"SAST002", "SAST005", "DAST001"},
}


def evaluate(actual, expected):
    tp, fp, fn = actual & expected, actual - expected, expected - actual
    return {"true_positive": sorted(tp), "false_positive": sorted(fp), "false_negative": sorted(fn),
            "precision": len(tp) / len(actual) if actual else None,
            "recall": len(tp) / len(expected) if expected else None}


def run_suite():
    reports = {}
    for name, expected in EXPECTED.items():
        protected = name == "validation"
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                if protected:
                    self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
                    self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(b"<html><title>Local fixture</title></html>")
            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            static = run_sast(Path(__file__).parent / "benchmarks" / name / "source.py")
            dynamic = run_dast(f"http://127.0.0.1:{server.server_port}/")
            actual = {f["rule_id"] for result in (static, dynamic) for f in result.findings}
            reports[name] = {**evaluate(actual, expected),
                             "errors": static.errors + dynamic.errors,
                             "findings": static.findings + dynamic.findings}
        finally:
            server.shutdown()
            server.server_close()
            worker.join()
    return {"scope": "Synthetic rule-level fixtures; not a full application security benchmark", "results": reports}


if __name__ == "__main__":
    report = run_suite()
    destination = Path("reports")
    destination.mkdir(exist_ok=True)
    (destination / "benchmark.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({name: {key: value for key, value in data.items() if key != "findings"}
                      for name, data in report["results"].items()}, ensure_ascii=True, indent=2))
    raise SystemExit(1 if any(r["errors"] or r["false_positive"] or r["false_negative"] for r in report["results"].values()) else 0)
