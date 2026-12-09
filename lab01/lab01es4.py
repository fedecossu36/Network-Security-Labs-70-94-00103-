import asyncio
import hashlib
import ssl
import threading

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import (
    ProtocolNegotiated,
    StreamReset,
    ConnectionTerminated,
)

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID


CARTELLA = Path(__file__).resolve().parent
CERTIFICATO = CARTELLA / "server_h3.crt"
CHIAVE = CARTELLA / "server_h3.key"
PORTA = 4433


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
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()
        )
    )

    CERTIFICATO.write_bytes(
        certificato.public_bytes(serialization.Encoding.PEM)
    )


# scelgo la risposta in base al metodo e al percorso richiesti
def prepara_risposta(metodo, percorso, protocollo, digest):
    percorso = percorso.split(b"?", 1)[0]

    if metodo == b"GET" and percorso == b"/":
        return 200, b"OK"

    if metodo == b"GET" and percorso == b"/proto":
        return 200, protocollo.encode("ascii")

    if metodo == b"POST" and percorso == b"/hash":
        return 200, digest.hexdigest().encode("ascii")

    if percorso in (b"/", b"/proto", b"/hash"):
        return 405, b""

    return 404, b""


class GestoreHTTPS(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def rispondi(self, codice, corpo):
        self.send_response(codice)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(corpo)))
        # segnalo che è disponibile anche http3 sulla porta 4433
        self.send_header("Alt-Svc", 'h3=":4433"')
        self.send_header("Connection", "close")
        self.end_headers()

        self.close_connection = True

        if corpo:
            self.wfile.write(corpo)

    def do_GET(self):
        codice, corpo = prepara_risposta(
            b"GET",
            urlsplit(self.path).path.encode("utf-8"),
            "HTTP/1.1",
            hashlib.sha256()
        )
        self.rispondi(codice, corpo)

    def do_POST(self):
        # calcolo sha256 sui dati ricevuti tramite https classico
        digest = hashlib.sha256()

        try:
            trasferimento = self.headers.get(
                "Transfer-Encoding", ""
            ).lower()

            # gestisco anche le richieste inviate a blocchi
            if trasferimento:
                if trasferimento != "chunked":
                    self.rispondi(400, b"")
                    return

                while True:
                    riga = self.rfile.readline(8192)
                    dimensione = int(riga.split(b";", 1)[0].strip(), 16)

                    if dimensione < 0:
                        raise ValueError()

                    if dimensione == 0:
                        while True:
                            trailer = self.rfile.readline(8192)
                            if trailer == b"\r\n":
                                break
                            if not trailer:
                                raise ValueError()
                        break

                    rimasti = dimensione
                    while rimasti:
                        pezzo = self.rfile.read(min(rimasti, 65536))
                        if not pezzo:
                            raise ValueError()
                        digest.update(pezzo)
                        rimasti -= len(pezzo)

                    if self.rfile.read(2) != b"\r\n":
                        raise ValueError()

            else:
                rimasti = int(self.headers.get("Content-Length", "0"))

                if rimasti < 0:
                    raise ValueError()

                while rimasti:
                    pezzo = self.rfile.read(min(rimasti, 65536))

                    if not pezzo:
                        raise ValueError()

                    digest.update(pezzo)
                    rimasti -= len(pezzo)

        except (ValueError, OSError):
            self.rispondi(400, b"")
            return

        codice, corpo = prepara_risposta(
            b"POST",
            urlsplit(self.path).path.encode("utf-8"),
            "HTTP/1.1",
            digest
        )
        self.rispondi(codice, corpo)


# proteggo con tls le connessioni ricevute tramite tcp
class ServerHTTPS(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, indirizzo, contesto):
        self.contesto = contesto
        super().__init__(indirizzo, GestoreHTTPS)

    def get_request(self):
        client, indirizzo = self.socket.accept()
        client.settimeout(10)

        try:
            client_tls = self.contesto.wrap_socket(
                client,
                server_side=True
            )
            return client_tls, indirizzo
        except OSError:
            client.close()
            raise


# gestisco separatamente le richieste dei vari stream quic
class GestoreHTTP3(QuicConnectionProtocol):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = None
        self.richieste = {}

    def quic_event_received(self, evento):
        if isinstance(evento, ProtocolNegotiated):
            self.http = H3Connection(self._quic)

        if isinstance(evento, StreamReset):
            self.richieste.pop(evento.stream_id, None)

        if isinstance(evento, ConnectionTerminated):
            self.richieste.clear()
            return

        if self.http is None:
            return

        for evento_http in self.http.handle_event(evento):
            if isinstance(evento_http, HeadersReceived):
                stream = evento_http.stream_id

                # evito di azzerare il digest quando arrivano le intestazioni finali
                if stream not in self.richieste:
                    intestazioni = dict(evento_http.headers)

                    self.richieste[stream] = {
                        "metodo": intestazioni.get(b":method", b""),
                        "percorso": intestazioni.get(b":path", b""),
                        "digest": hashlib.sha256(),
                    }

                if evento_http.stream_ended:
                    self.completa_richiesta(stream)

            elif isinstance(evento_http, DataReceived):
                stream = evento_http.stream_id
                richiesta = self.richieste.get(stream)

                if richiesta is not None:
                    # aggiorno il calcolo di sha256 man mano che arrivano i dati
                    richiesta["digest"].update(evento_http.data)

                    if evento_http.stream_ended:
                        self.completa_richiesta(stream)

    # invio la risposta quando lo stream della richiesta è completo
    def completa_richiesta(self, stream):
        richiesta = self.richieste.pop(stream, None)

        if richiesta is None:
            return

        codice, corpo = prepara_risposta(
            richiesta["metodo"],
            richiesta["percorso"],
            "HTTP/3",
            richiesta["digest"]
        )

        self.http.send_headers(
            stream_id=stream,
            headers=[
                (b":status", str(codice).encode("ascii")),
                (b"content-type", b"text/plain; charset=utf-8"),
                (b"content-length", str(len(corpo)).encode("ascii")),
            ],
            end_stream=not corpo
        )

        if corpo:
            self.http.send_data(
                stream_id=stream,
                data=corpo,
                end_stream=True
            )

        self.transmit()

        print(
            "HTTP/3:",
            richiesta["metodo"].decode("ascii", errors="replace"),
            richiesta["percorso"].decode("utf-8", errors="replace"),
            "->",
            codice
        )


async def main():
    genera_certificato()

    contesto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contesto.minimum_version = ssl.TLSVersion.TLSv1_2
    contesto.load_cert_chain(str(CERTIFICATO), str(CHIAVE))
    contesto.set_alpn_protocols(["http/1.1"])

    # preparo la configurazione per http3
    configurazione = QuicConfiguration(
        is_client=False,
        alpn_protocols=["h3"],
        max_data=16 * 1024 * 1024,
        max_stream_data=1024 * 1024
    )
    configurazione.load_cert_chain(
        str(CERTIFICATO),
        str(CHIAVE)
    )

    # avvio https su tcp e http3 su udp usando la stessa porta
    with ServerHTTPS(("0.0.0.0", PORTA), contesto) as server_tcp:
        server_quic = await serve(
            host="0.0.0.0",
            port=PORTA,
            configuration=configurazione,
            create_protocol=GestoreHTTP3
        )

        thread_tcp = threading.Thread(
            target=server_tcp.serve_forever,
            daemon=True
        )
        thread_tcp.start()

        print("HTTPS HTTP/1.1 in ascolto su TCP 4433...")
        print("HTTP/3 in ascolto su UDP 4433...")
        print("Premi Ctrl+C per arrestare entrambi.")

        try:
            await asyncio.Future()
        finally:
            # chiudo entrambi i server quando interrompo il programma
            server_quic.close()
            server_tcp.shutdown()
            thread_tcp.join()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nServer arrestati.")