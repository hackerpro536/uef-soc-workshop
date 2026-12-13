"""Web giả lập cho lab. Không có lỗ hổng thật: mục đích chỉ là nhận lưu lượng để IDS phát hiện."""
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PAGE = """<!doctype html><meta charset="utf-8"><title>Student Portal (lab)</title>
<h1>Student Portal (lab)</h1>
<form action="/search"><input name="q" placeholder="Tìm môn học"><button>Tìm</button></form>
<p>{body}</p>"""


class Handler(BaseHTTPRequestHandler):
    def _send(self, body, code=200):
        data = PAGE.format(body=body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/search":
            q = parse_qs(url.query).get("q", [""])[0]
            self._send("Không tìm thấy kết quả cho: " + html.escape(q))
        elif url.path == "/":
            self._send("Xin chào.")
        else:
            self._send("Không có trang này.", 404)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
        self._send("Sai tên đăng nhập hoặc mật khẩu.", 401)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()
