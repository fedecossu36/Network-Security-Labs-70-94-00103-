# importo gli strumenti che servono al server
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs


# salvo le note in memoria usando un dizionario
note = {}

# parto da uno per assegnare un numero a ogni nuova nota
prossimo_id = 1

# uso un blocco per accedere alle note una richiesta alla volta
blocco = threading.Lock()


# questa classe gestisce le richieste ricevute dal server
class GestoreHTTP(BaseHTTPRequestHandler):

    # preparo e invio una risposta al client
    def rispondi(self, codice, contenuto=None):
        corpo = b""

        # se ho un contenuto lo trasformo in json e poi in byte
        if contenuto is not None:
            corpo = json.dumps(
                contenuto, ensure_ascii=False
            ).encode("utf-8")

        # invio il codice che indica il risultato della richiesta
        self.send_response(codice)

        # indico che il contenuto della risposta è in formato json
        if contenuto is not None:
            self.send_header("Content-Type", "application/json")

        # indico la lunghezza del corpo e la chiusura della connessione
        self.send_header("Content-Length", str(len(corpo)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

        # invio il corpo se presente tranne nelle richieste head
        if corpo and self.command != "HEAD":
            self.wfile.write(corpo)

    # prendo solo il percorso senza i parametri della richiesta
    def percorso(self):
        return urlsplit(self.path).path

    # ricavo il numero della nota dal percorso
    def id_nota(self):
        percorso = self.percorso()

        # controllo che il percorso inizi con il prefisso delle note
        if not percorso.startswith("/notes/"):
            return None

        valore = percorso[len("/notes/"):]

        # accetto solo un valore presente e composto da cifre
        if not valore or any(c not in "0123456789" for c in valore):
            return None

        # provo a trasformare il valore in un numero intero
        try:
            return int(valore)
        except ValueError:
            return None

    # rifiuto il metodo per i percorsi delle note oppure segnalo percorso non trovato
    def metodo_non_consentito(self):
        percorso = self.percorso()

        if percorso == "/notes" or percorso.startswith("/notes/"):
            self.rispondi(405)
        else:
            self.rispondi(404)

    # gestisco le richieste per leggere i dati
    def do_GET(self):
        url = urlsplit(self.path)
        percorso = url.path

        # sul percorso principale rispondo senza contenuto
        if percorso == "/":
            self.rispondi(200)
            return

        # restituisco il messaggio ricevuto nel parametro msg
        if percorso == "/echo":
            parametri = parse_qs(url.query, keep_blank_values=True)
            messaggio = parametri.get("msg", [""])[0]

            self.rispondi(200, {"msg": messaggio})
            return

        # non permetto di leggere tutte le note insieme
        if percorso == "/notes":
            self.rispondi(405)
            return

        identificativo = self.id_nota()

        # se il percorso non contiene un numero valido rispondo con un errore
        if identificativo is None:
            self.rispondi(404)
            return

        # cerco la nota mentre il blocco impedisce modifiche contemporanee
        with blocco:
            testo = note.get(identificativo)

        # restituisco la nota oppure segnalo che non esiste
        if testo is None:
            self.rispondi(404)
        else:
            self.rispondi(
                200,
                {"id": identificativo, "text": testo}
            )

    # gestisco le richieste per creare una nuova nota
    def do_POST(self):
        global prossimo_id

        # accetto nuove note solo sul percorso previsto
        if self.percorso() != "/notes":
            self.metodo_non_consentito()
            return

        # leggo il tipo di contenuto togliendo eventuali parametri aggiuntivi
        tipo = self.headers.get("Content-Type", "")
        tipo = tipo.split(";", 1)[0].strip().lower()

        # rifiuto i contenuti che non sono dichiarati come json
        if tipo != "application/json":
            self.rispondi(415)
            return

        try:
            # leggo la lunghezza dichiarata del corpo della richiesta
            lunghezza = int(self.headers.get("Content-Length", "0"))

            if lunghezza <= 0:
                self.rispondi(400)
                return

            # leggo il corpo e trasformo il json in dati python
            corpo = self.rfile.read(lunghezza)
            dati = json.loads(corpo.decode("utf-8"))

        # segnalo un errore se la lunghezza o il contenuto non sono validi
        except (ValueError, UnicodeDecodeError):
            self.rispondi(400)
            return

        # controllo che il json contenga un oggetto
        if not isinstance(dati, dict):
            self.rispondi(400)
            return

        # controllo che il campo text esista e contenga una stringa
        if "text" not in dati or not isinstance(dati["text"], str):
            self.rispondi(400)
            return

        # assegno il numero e salvo la nota mentre tengo il blocco
        with blocco:
            identificativo = prossimo_id
            prossimo_id += 1
            note[identificativo] = dati["text"]

        # confermo la creazione e restituisco il numero della nuova nota
        self.rispondi(201, {"id": identificativo})

    # gestisco le richieste per eliminare una nota
    def do_DELETE(self):
        # non permetto di eliminare tutte le note insieme
        if self.percorso() == "/notes":
            self.rispondi(405)
            return

        identificativo = self.id_nota()

        if identificativo is None:
            self.rispondi(404)
            return

        # controllo se la nota esiste e la elimino mentre tengo il blocco
        with blocco:
            esiste = identificativo in note

            if esiste:
                del note[identificativo]

        # confermo senza contenuto oppure segnalo che la nota non esiste
        if esiste:
            self.rispondi(204)
        else:
            self.rispondi(404)

    # gestisco tutti gli altri metodi tramite la stessa funzione di rifiuto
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
    # creo il server sulla porta 8080 in ascolto su tutte le interfacce ipv4
    server = ThreadingHTTPServer(("0.0.0.0", 8080), GestoreHTTP)

    print("Server HTTP in ascolto sulla porta 8080...")

    try:
        # tengo il server in attesa di richieste
        server.serve_forever()
    except KeyboardInterrupt:
        # gestisco lo stop da tastiera
        print("\nServer arrestato")
    finally:
        # chiudo il server e libero le risorse
        server.server_close()


# avvio il server solo se eseguo direttamente questo file
if __name__ == "__main__":
    main()