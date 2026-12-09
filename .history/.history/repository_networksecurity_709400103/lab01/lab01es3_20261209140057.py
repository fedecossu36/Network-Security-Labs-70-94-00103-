import json
import secrets
import ssl
import threading

from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID


# uso i file nella stessa cartella dello script
CARTELLA = Path(__file__).resolve().parent

CERTIFICATO = CARTELLA / "server.crt"
CHIAVE = CARTELLA / "server.key"
CA_CORSO = CARTELLA / "ca.crt"

sessioni = {}
blocco = threading.Lock()


# creo la chiave e un certificato autofirmato per il server
def genera_certificato():
    chiave = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    nome = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "server.netsec.lab"
        )
    ])

    adesso = datetime.now(timezone.utc)

    certificato = (
        x509.CertificateBuilder()
        .subject_name(nome)
        .issuer_name(nome)
        .public_key(chiave.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(adesso - timedelta(minutes=5))
        .not_valid_after(adesso + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("server.netsec.lab")
            ]),
            critical=False
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True
        )
        .add_extension(
            x509.ExtendedKeyUsage([
                ExtendedKeyUsageOID.SERVER_AUTH
            ]),
            critical=False
        )
        .sign(chiave, hashes.SHA256())
    )

    CHIAVE.write_bytes(
        chiave.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
    )

    CERTIFICATO.write_bytes(
        certificato.public_bytes(serialization.Encoding.PEM)
    )


# preparo le risposte usate da entrambi i server
class GestoreBase(BaseHTTPRequestHandler):

    def rispondi(self, codice, corpo=b"", tipo=None, cookie=None):
        self.send_response(codice)

        if tipo is not None:
            self.send_header("Content-Type", tipo)

        if cookie is not None:
            self.send_header("Set-Cookie", cookie)

        self.send_header("Content-Length", str(len(corpo)))
        self.send_header("Connection", "close")
        self.end_headers()

        self.close_connection = True

        if corpo:
            self.wfile.write(corpo)

    def rispondi_json(self, codice, dati, cookie=None):
        corpo = json.dumps(
            dati, ensure_ascii=False
        ).encode("utf-8")

        self.rispondi(
            codice,
            corpo,
            "application/json",
            cookie
        )

    def percorso(self):
        return urlsplit(self.path).path


class GestoreHTTPS(GestoreBase):

    def do_GET(self):
        percorso = self.percorso()

        if percorso == "/":
            self.rispondi(200)
            return

        # cerco la sessione usando il cookie ricevuto
        if percorso == "/me":
            cookie = SimpleCookie()

            try:
                cookie.load(self.headers.get("Cookie", ""))
            except CookieError:
                self.rispondi(401)
                return

            if "session" not in cookie:
                self.rispondi(401)
                return

            token = cookie["session"].value

            with blocco:
                utente = sessioni.get(token)

            if utente is None:
                self.rispondi(401)
                return

            self.rispondi_json(200, {"user": utente})
            return

        self.rispondi(404)

    # controllo i dati ricevuti per il login
    def do_POST(self):
        if self.percorso() != "/login":
            self.rispondi(404)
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

        if dati.get("password") != "netsec":
            self.rispondi(401)
            return

        utente = dati.get("user")

        if not isinstance(utente, str):
            self.rispondi(400)
            return

        # creo un token casuale e lo associo al nome utente
        token = secrets.token_urlsafe(32)

        with blocco:
            sessioni[token] = utente

        # imposto il cookie della sessione con le opzioni di sicurezza
        cookie = (
            f"session={token}; Path=/; "
            "Secure; HttpOnly; SameSite=Lax"
        )

        self.rispondi_json(
            200,
            {"user": utente},
            cookie=cookie
        )


class GestoreMTLS(GestoreBase):

    def do_GET(self):
        if self.percorso() != "/whoami":
            self.rispondi(404)
            return

        # leggo il nome del client dal suo certificato
        certificato_client = self.connection.getpeercert()
        nome_client = None

        for gruppo in certificato_client.get("subject", ()):
            for attributo, valore in gruppo:
                if attributo == "commonName":
                    nome_client = valore
                    break

            if nome_client is not None:
                break

        if nome_client is None:
            self.rispondi(400)
            return

        self.rispondi(
            200,
            nome_client.encode("utf-8"),
            "text/plain; charset=utf-8"
        )


# proteggo con tls le connessioni ricevute dal server
class ServerTLS(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, indirizzo, gestore, contesto):
        self.contesto = contesto
        super().__init__(indirizzo, gestore)

    def get_request(self):
        client, indirizzo = self.socket.accept()
        client.settimeout(10)

        try:
            client_tls = self.contesto.wrap_socket(
                client,
                server_side=True
            )
            return client_tls, indirizzo

        except (OSError, ValueError):
            client.close()
            raise


# imposto tls e carico il certificato del server
def crea_contesto(mtls=False):
    contesto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contesto.minimum_version = ssl.TLSVersion.TLSv1_2

    contesto.load_cert_chain(
        certfile=str(CERTIFICATO),
        keyfile=str(CHIAVE)
    )

    # con mtls richiedo e verifico anche il certificato del client
    if mtls:
        contesto.load_verify_locations(cafile=str(CA_CORSO))
        contesto.verify_mode = ssl.CERT_REQUIRED

    return contesto


def main():
    if not CA_CORSO.is_file():
        print("ERRORE: manca il file ca.crt del corso.")
        print("Mettilo in questa cartella:", CARTELLA)
        return

    genera_certificato()

    contesto_https = crea_contesto()
    contesto_mtls = crea_contesto(mtls=True)

    with ServerTLS(
        ("0.0.0.0", 8443),
        GestoreHTTPS,
        contesto_https
    ) as server_https:

        with ServerTLS(
            ("0.0.0.0", 8444),
            GestoreMTLS,
            contesto_mtls
        ) as server_mtls:

            # avvio i due server in thread separati
            thread_https = threading.Thread(
                target=server_https.serve_forever,
                daemon=True
            )

            thread_mtls = threading.Thread(
                target=server_mtls.serve_forever,
                daemon=True
            )

            thread_https.start()
            thread_mtls.start()

            print("Server HTTPS in ascolto sulla porta 8443...")
            print("Server mTLS in ascolto sulla porta 8444...")
            print("Premi Ctrl+C per arrestare entrambi.")

            try:
                while True:
                    thread_https.join(timeout=1)
            except KeyboardInterrupt:
                print("\nArresto dei server...")
            finally:
                # fermo entrambi i server quando interrompo il programma
                server_https.shutdown()
                server_mtls.shutdown()


if __name__ == "__main__":
    main()