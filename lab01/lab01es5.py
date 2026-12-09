
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from urllib.parse import urlsplit


class OnionServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, handler):
        super().__init__(address, handler)
        # preparo lo spazio per il token e il blocco per proteggerlo
        self.last_token = b""
        self.token_lock = Lock()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    # invio il codice e il contenuto della risposta
    def send_response_body(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path

        if path == "/":
            self.send_response_body(200, b"Onion service is running")
            return

        # restituisco il token salvato
        if path == "/claim":
            with self.server.token_lock:
                token = self.server.last_token

            self.send_response_body(200, token)
            return

        self.send_response_body(404, b"Not Found")

    # ricevo un nuovo token sul percorso claim
    def do_POST(self):
        path = urlsplit(self.path).path

        if path != "/claim":
            self.send_response_body(404, b"Not Found")
            return

        # controllo la lunghezza dichiarata prima di leggere il contenuto
        try:
            length = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            self.send_response_body(400, b"Invalid Content-Length")
            return

        if length < 0:
            self.send_response_body(411, b"Content-Length required")
            return

        if length > 65536:
            self.send_response_body(413, b"Payload too large")
            return

        token = self.rfile.read(length)

        if len(token) != length:
            self.send_response_body(400, b"Incomplete body")
            return

        # salvo il nuovo token evitando accessi contemporanei
        with self.server.token_lock:
            self.server.last_token = token

        self.send_response_body(200, b"OK")


# avvio il server sulla porta 8090
if __name__ == "__main__":
    HOST = "0.0.0.0"
    PORT = 8090

    server = OnionServer((HOST, PORT), Handler)

    print(f"Server listening on {HOST}:{PORT}")
    print("Press CTRL+C to stop")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server...")
    finally:
        server.server_close()