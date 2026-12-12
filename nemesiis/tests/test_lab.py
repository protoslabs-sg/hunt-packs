"""Synthetic lab: one local mock server per real-world case, asserting the verdict.

Each mock answers GET / the way that kind of server does, and each case asserts
the verdict and that the scanner sent exactly one GET /.

    python3 tests/test_lab.py
"""
import http.server
import os
import socket
import sys
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import nemesiis_check as nc  # noqa: E402

WEBFORMS_BODY = (
    '<html><body><form method="post" action="./Default.aspx" id="form1">'
    '<input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="dDwtMTA4..." />'
    '<script src="/WebResource.axd?d=abc&amp;t=1" type="text/javascript"></script>'
    "</form></body></html>"
)

CASES = {
    # name: (status, headers, body, expected verdict)
    "iis10-webforms": (200, [("Server", "Microsoft-IIS/10.0"), ("X-Powered-By", "ASP.NET"),
                             ("X-AspNet-Version", "4.0.30319"),
                             ("Set-Cookie", "ASP.NET_SessionId=x1; path=/; HttpOnly")],
                       WEBFORMS_BODY, "AFFECTED_STACK"),
    "iis85-webforms": (200, [("Server", "Microsoft-IIS/8.5"), ("X-Powered-By", "ASP.NET"),
                             ("X-AspNet-Version", "4.0.30319")],
                       WEBFORMS_BODY, "AFFECTED_STACK_NO_FIX"),
    # IIS adds X-Powered-By: ASP.NET by default even for ASP.NET Core apps.
    "iis10-aspnetcore": (200, [("Server", "Microsoft-IIS/10.0"), ("X-Powered-By", "ASP.NET")],
                         '{"status":"ok"}', "POSSIBLE"),
    "iis10-headers-stripped-static": (200, [("Server", "Microsoft-IIS/10.0")],
                                      "<html><body>Welcome</body></html>", "POSSIBLE"),
    "webforms-behind-proxy": (200, [("Server", "cloudflare")], WEBFORMS_BODY, "AFFECTED_STACK"),
    "iis10-redirect-to-login-aspx": (302, [("Server", "Microsoft-IIS/10.0"),
                                           ("Location", "/Account/Login.aspx?ReturnUrl=%2f")],
                                     "", "AFFECTED_STACK"),
    "iis10-forms-auth-cookie": (200, [("Server", "Microsoft-IIS/10.0"),
                                      ("Set-Cookie", ".ASPXAUTH=abc; path=/; HttpOnly")],
                                "<html></html>", "AFFECTED_STACK"),
    # A link out to someone else's .aspx page says nothing about this server.
    "nginx-links-external-aspx": (200, [("Server", "nginx/1.24.0")],
                                  '<a href="https://support.example.org/kb/Article.aspx">KB</a>', "NOT_DETECTED"),
    "nginx": (200, [("Server", "nginx/1.24.0")], "<html><body>hi</body></html>", "NOT_DETECTED"),
    "apache-php": (200, [("Server", "Apache/2.4.58"), ("X-Powered-By", "PHP/8.2.1")],
                   "<html></html>", "NOT_DETECTED"),
}


def serve(status, headers, body):
    payload = body.encode()

    class H(http.server.BaseHTTPRequestHandler):
        seen = []

        def do_GET(self):
            H.seen.append((self.command, self.path))
            self.send_response_only(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, H


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    failures = 0
    for name, (status, headers, body, want) in CASES.items():
        srv, handler = serve(status, headers, body)
        port = srv.server_address[1]
        got = nc.check(f"http://127.0.0.1:{port}", 5)[0]
        srv.shutdown()
        ok = got["verdict"] == want and handler.seen == [("GET", "/")]
        failures += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {name:<32} {got['verdict']:<22} (want {want}; requests {handler.seen})")

    got = nc.check(f"http://127.0.0.1:{free_port()}", 2)[0]
    ok = got["verdict"] == "ERROR"
    failures += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {'closed-port':<32} {got['verdict']}")

    print("RESULT:", "PASS" if not failures else f"FAIL ({failures})")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
