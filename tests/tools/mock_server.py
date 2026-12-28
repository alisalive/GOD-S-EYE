#!/usr/bin/env python3
"""
Deterministic local mock target for GOD-S-EYE e2e tests (Python original vs Rust).
Run: python mock_server.py [port ...]   (default: 8080)
"""
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

HOME = """<!DOCTYPE html>
<html><head>
<meta name="generator" content="WordPress 6.4.2">
<title>Mock Target Site \u2014 Home</title>
<link rel="stylesheet" href="/wp-content/themes/demo/style.css">
<link rel="stylesheet" href="/css/bootstrap-3.3.7.min.css">
<link rel="stylesheet" href="/css/tailwind.min.css">
</head><body>
<h1>Welcome to the mock site</h1>
<p>Contact us: info@company.com</p>
<script src="/js/jquery-1.12.4.min.js"></script>
<script>gtag('config', 'G-TEST123');</script>
<a href="/about">About</a> <a href="/contact">Contact</a>
</body></html>
"""

CONTACT = """<!DOCTYPE html><html><head><title>Contact</title></head>
<body><p>Sales: sales@company.com</p><p>Support: help@company.com</p></body></html>"""

ENV_BODY = "APP_ENV=production\nDB_PASSWORD=supersecret\nAPI_KEY=abc123key\nSECRET_KEY=xyz\n"


def route(path, query, headers, method):
    """Return (status, headers_dict, body_str)."""
    if path == "/" and query:
        from urllib.parse import parse_qs
        qs = parse_qs(query, keep_blank_values=True)
        idv = qs.get("id", [""])[0]
        if idv == "1'":
            return 500, {"Content-Type": "text/html"}, (
                "<html><body><h1>Database Error</h1><p>You have an error in your SQL syntax near '1'' at line 1</p></body></html>"
            )
        if idv == "1":
            return 200, {
                "Content-Type": "text/html; charset=utf-8",
                "Server": "Apache/2.4.54 (Ubuntu)",
                "X-Powered-By": "PHP/8.2.1",
                "Set-Cookie": "PHPSESSID=abc123; Path=/",
            }, HOME
        if "q" in qs or "search" in qs:
            val = (qs.get("q") or qs.get("search") or [""])[0]
            return 200, {"Content-Type": "text/html"}, "<html><body>Results for: " + val + "</body></html>"
        return 200, {
            "Content-Type": "text/html; charset=utf-8",
            "Server": "Apache/2.4.54 (Ubuntu)",
            "X-Powered-By": "PHP/8.2.1",
            "Set-Cookie": "PHPSESSID=abc123; Path=/",
        }, HOME
    if path == "/":
        return 200, {
            "Content-Type": "text/html; charset=utf-8",
            "Server": "Apache/2.4.54 (Ubuntu)",
            "X-Powered-By": "PHP/8.2.1",
            "Set-Cookie": "PHPSESSID=abc123; Path=/",
        }, HOME
    if path == "/contact":
        return 200, {"Content-Type": "text/html; charset=utf-8"}, CONTACT
    if path == "/.env":
        return 200, {"Content-Type": "text/plain"}, ENV_BODY
    if path == "/.git/HEAD":
        return 200, {"Content-Type": "text/plain"}, "ref: refs/heads/main\n"
    if path == "/phpinfo.php":
        return 200, {"Content-Type": "text/html"}, (
            "<html><head><title>phpinfo()</title></head><body>"
            "<h1>PHP Version 8.2.1</h1><table><tr><td>phpinfo</td><td>enabled</td></tr></table>"
            + "<p>more content</p>" * 40 + "</body></html>"
        )
    if path == "/debug":
        return 200, {"Content-Type": "text/html"}, (
            "<html><body><h1>Debug</h1><pre>Traceback (most recent call last):\n"
            "  File \"app.py\", line 42, in handler\n    raise Exception('boom')\n"
            "Exception: boom</pre>" + "<p>debug output</p>" * 40 + "</body></html>"
        )
    if path == "/swagger.json":
        return 200, {"Content-Type": "application/json"}, '{"openapi":"3.0.0","paths":{"/users":{},"/items":{}}}'
    if path == "/graphql":
        return 200, {"Content-Type": "application/json"}, '{"data":{"__schema":{"queryType":{"name":"Query"}}}}'
    if path == "/api/":
        return 200, {"Content-Type": "application/json"}, '{"data":[{"id":1},{"id":2}],"result":"ok"}'
    if path == "/sitemap.xml":
        return 200, {"Content-Type": "application/xml"}, '<?xml version="1.0"?><urlset><url><loc>http://127.0.0.1/</loc></url></urlset>'
    if path == "/robots.txt":
        return 200, {"Content-Type": "text/plain"}, "User-agent: *\nDisallow: /admin\n"
    if path == "/admin/":
        return 200, {"Content-Type": "text/html"}, (
            "<html><head><title>Admin Login</title></head><body><form>"
            + "<input name='admin' type='text'>" * 30 + "</form></body></html>"
        )
    if path == "/about":
        return 200, {"Content-Type": "text/html"}, "<html><body><h1>About us</h1><p>We build things.</p></body></html>"
    # default 404 (small body)
    return 404, {"Content-Type": "text/plain"}, "Not Found"


class Server(ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Apache/2.4.54 (Ubuntu)"
    sys_version = ""

    def version_string(self):
        return "Apache/2.4.54 (Ubuntu)"

    def log_message(self, fmt, *args):
        pass

    def _handle(self, method):
        parsed = urlparse(self.path)
        status, headers, body = route(parsed.path, parsed.query, self.headers, method)
        data = body.encode("utf-8") if method != "HEAD" else b""
        self.send_response(status)
        # send_response adds Server/Date; override Server with mock value if provided
        for k, v in headers.items():
            if k == "Server":
                continue
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body.encode("utf-8"))))
        self.end_headers()
        if data:
            try:
                self.wfile.write(data)
            except BrokenPipeError:
                pass

    def do_GET(self):
        self._handle("GET")

    def do_HEAD(self):
        self._handle("HEAD")


def serve(port):
    httpd = Server(("127.0.0.1", port), Handler)
    httpd.daemon_threads = True
    httpd.serve_forever()


def main():
    ports = [int(a) for a in sys.argv[1:]] or [8080]
    for p in ports[1:]:
        t = threading.Thread(target=serve, args=(p,), daemon=True)
        t.start()
    print("mock server on " + ",".join(str(p) for p in ports), flush=True)
    serve(ports[0])


if __name__ == "__main__":
    main()
