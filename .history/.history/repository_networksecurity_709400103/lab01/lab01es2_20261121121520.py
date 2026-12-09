import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs


note = {}
prossimo_id = 1
blocco = threading.Lock()


class GestoreHTTP(BaseHTTPRequestHandler):

    def rispondi(self, codice, contenuto=None):
        corpo = b""

        if contenuto is not None:
            corpo = json.dumps(
                contenuto, ensure_ascii=False
            ).encode("utf-8")

        self.send_response(codice)

        if contenuto is not None:
            self.send_header("Content-Type", "application/json")

        self.send_header("Content-Length", str(len(corpo)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

        if corpo and self.command != "HEAD":
            self.wfile.write(corpo)

    def percorso(self):
        return urlsplit(self.path).path

    def id_nota(self):
        percorso = self.percorso()

        if not percorso.startswith("/notes/"):
            return None

        valore = percorso[len("/notes/"):]

        if not valore or any(c not in "0123456789" for c in valore):
            return None

        try:
            return int(valore)
        except ValueError:
            return None

    def metodo_non_consentito(self):
        percorso = self.percorso()

        if percorso == "/notes" or percorso.startswith("/notes/"):
            self.rispondi(405)
        else:
            self.rispondi(404)

    def do_GET(self):
        url = urlsplit(self.path)
        percorso = url.path

        if percorso == "/":
            self.rispondi(200)
            return

        if percorso == "/echo":
            parametri = parse_qs(url.query, keep_blank_values=True)
            messaggio = parametri.get("msg", [""])[0]

            self.rispondi(200, {"msg": messaggio})
            return

        if percorso == "/notes":
            self.rispondi(405)
            return

        identificativo = self.id_nota()

        if identificativo is None:
            self.rispondi(404)
            return

        with blocco:
            testo = note.get(identificativo)

        if testo is None:
            self.rispondi(404)
        else:
            self.rispondi(
                200,
                {"id": identificativo, "text": testo}
            )

    def do_POST(self):
        global prossimo_id

        if self.percorso() != "/notes":
            self.metodo_non_consentito()
            return

        tipo = self.headers.get("Content-Type", "")
        tipo = tipo.split(";", 1)[0].strip().lower()

        if tipo != "application/json":
            self.rispondi(415)
            return

        try:
            lunghezza = int(self.headers.get("Content-Length", "0"))

            if lunghezza <= 0:
                self.rispondi(400)
                return

            corpo = self.rfile.read(lunghezza)
            dati = json.loads(corpo.decode("utf-8"))

        except (ValueError, UnicodeDecodeError):
            self.rispondi(400)
            return

        if not isinstance(dati, dict):
            self.rispondi(400)
            return

        if "text" not in dati or not isinstance(dati["text"], str):
            self.rispondi(400)
            return

        with blocco:
            identificativo = prossimo_id
            prossimo_id += 1
            note[identificativo] = dati["text"]

        self.rispondi(201, {"id": identificativo})

    def do_DELETE(self):
        if self.percorso() == "/notes":
            self.rispondi(405)
            return

        identificativo = self.id_nota()

        if identificativo is None:
            self.rispondi(404)
            return

        with blocco:
            esiste = identificativo in note

            if esiste:
                del note[identificativo]

        if esiste:
            self.rispondi(204)
        else:
            self.rispondi(404)

    def do_PUT(self):
        self.metodo_non_consentito()

    def do_PATCH(self):
        self.metodo_non_consentito()

    def do_HEAD(self):
        self.metodo_non_consentito()

    def do_OPTIONS(self):
        self.metodo_non_consentito()

    def do_TRACE(self):
        self.metodo_non_consentito()

    def do_CONNECT(self):
        self.metodo_non_consentito()


def main():
    server = ThreadingHTTPServer(("0.0.0.0", 8080), GestoreHTTP)

    print("Server HTTP in ascolto sulla porta 8080...")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer arrestato")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()