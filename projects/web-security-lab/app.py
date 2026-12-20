"""Intentionally vulnerable local training app. Never deploy this app."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

USERS = {"1001": ("Amina Example", "amina@example.test"), "1002": ("Bilal Example", "bilal@example.test")}

class Handler(BaseHTTPRequestHandler):
    def send_html(self, body, status=200):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self.send_html("&lt;h1&gt;Web Security Assessment Lab&lt;/h1&gt;&lt;ul&gt;&lt;li&gt;&lt;a href='/search?q=hello'&gt;Reflected XSS&lt;/a&gt;&lt;/li&gt;&lt;li&gt;&lt;a href='/profile/1001'&gt;Profile 1001&lt;/a&gt;&lt;/li&gt;&lt;li&gt;&lt;a href='/change-email'&gt;CSRF demo&lt;/a&gt;&lt;/li&gt;&lt;li&gt;&lt;a href='/debug-error'&gt;Verbose error&lt;/a&gt;&lt;/li&gt;&lt;/ul&gt;&lt;p&gt;LOCAL TRAINING ONLY&lt;/p&gt;")
        elif parsed.path == "/search":
            # INTENTIONALLY VULNERABLE: unescaped reflection for XSS training.
            term = parse_qs(parsed.query).get("q", [""])[0]
            self.send_html(f"&lt;h2&gt;Search results for: {term}&lt;/h2&gt;")
        elif parsed.path.startswith("/profile/"):
            # INTENTIONALLY VULNERABLE: no authentication/ownership check.
            user = USERS.get(parsed.path.rsplit("/", 1)[-1])
            self.send_html(f"&lt;h2&gt;{user[0]}&lt;/h2&gt;&lt;p&gt;{user[1]}&lt;/p&gt;" if user else "Not found", 200 if user else 404)
        elif parsed.path == "/change-email":
            self.send_html("&lt;form method='post'&gt;&lt;label&gt;New email &lt;input name='email'&gt;&lt;/label&gt;&lt;button&gt;Change email&lt;/button&gt;&lt;/form&gt;")
        elif parsed.path == "/debug-error":
            self.send_html("&lt;h2&gt;Internal error&lt;/h2&gt;&lt;pre&gt;RuntimeError: Training exception: internal database connection failed&lt;/pre&gt;", 500)
        else:
            self.send_html("Not found", 404)

    def do_POST(self):
        if urlparse(self.path).path != "/change-email":
            self.send_html("Not found", 404)
            return
        # INTENTIONALLY VULNERABLE: no CSRF token validation.
        length = int(self.headers.get("Content-Length", "0"))
        data = parse_qs(self.rfile.read(length).decode(errors="replace"))
        self.send_html("Training demo: email changed to " + data.get("email", [""])[0])

if __name__ == "__main__":
    print("Training lab listening on http://127.0.0.1:5000 (local only)")
    HTTPServer(("127.0.0.1", 5000), Handler).serve_forever()
