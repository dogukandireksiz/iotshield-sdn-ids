"""h1 için küçük HTTP sunucusu: GET'te `python3 -m http.server` gibi, POST'ta gövdeyi okur.

Faz 7: `slowhttptest -B` (yavaş gövde, torshammer benzeri) POST kabul edip gövdeyi bekleyen bir
sunucu ister. `http.server`'da do_POST yok; anında 501 dönüp bağlantıyı kapatır, saldırı hiç tutunmaz.
Kullanım (h1 içinde): python3 post_server.py 80
"""
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_PORT = 80
READ_CHUNK_BYTES = 1024


# http.server bir handler sınıfı istiyor; sınıf kuralının tek istisnası bu (sadece iki metot).
class PostHandler(SimpleHTTPRequestHandler):
    def do_POST(self):
        """Gövdeyi (Content-Length bayt) küçük parçalarla okur, sonra 200 döner."""
        remaining = int(self.headers.get("Content-Length", 0))
        # Parça parça okunur: yavaş gövde istemcisi birkaç saniyede bir birkaç bayt gönderir.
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
        """Erişim logu yazılmaz: binlerce saldırı isteği sadece terminali doldurur."""
        return


def main():
    """Çok iş parçacıklı sunucuyu verilen portta (varsayılan 80) başlatır."""
    port = DEFAULT_PORT
    if len(sys.argv) > 1:
        port = int(sys.argv[1])
    server = ThreadingHTTPServer(("0.0.0.0", port), PostHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
