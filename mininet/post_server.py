"""Small HTTP server for h1: behaves like `python3 -m http.server` for GET and reads the body for POST.

`slowhttptest -B` (slow body, similar to torshammer) needs a server that accepts POST and waits for the body.
`http.server` has no do_POST; it returns 501 immediately and closes the connection, so the attack never takes hold.
Usage (inside h1): python3 post_server.py 80
"""
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_PORT = 80
READ_CHUNK_BYTES = 1024


# http.server requires a handler class, so a small class is used here (two methods only).
class PostHandler(SimpleHTTPRequestHandler):
    def do_POST(self):
        """Reads the body (Content-Length bytes) in small chunks, then returns 200."""
        remaining = int(self.headers.get("Content-Length", 0))
        # Read in chunks: the slow-body client sends a few bytes every few seconds.
        while remaining > 0:
            chunk = self.rfile.read(min(READ_CHUNK_BYTES, remaining))
            if not chunk:
                break
            remaining = remaining - len(chunk)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format, *args):
        """No access log is written: thousands of attack requests would only flood the terminal."""
        return


def main():
    """Starts the multi-threaded server on the given port (default 80)."""
    port = DEFAULT_PORT
    if len(sys.argv) > 1:
        port = int(sys.argv[1])
    server = ThreadingHTTPServer(("0.0.0.0", port), PostHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
