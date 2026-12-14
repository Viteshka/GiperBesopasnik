"""Read-only local bulletin board used for the final held-out check."""
from http.server import BaseHTTPRequestHandler, HTTPServer


class Bulletin(BaseHTTPRequestHandler):
    def do_GET(self):
        page = "<!doctype html><title>Bulletin</title><h1>Campus bulletin</h1>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'")
        self.end_headers()
        self.wfile.write(page.encode())


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8769), Bulletin).serve_forever()
