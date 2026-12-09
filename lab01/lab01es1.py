import socket
import threading

# qui tengo i valori di tutti i client
dati = {}

# serve per accedere ai dati un thread alla volta
blocco = threading.Lock()


def rispondi(comando):
    if comando == "PING":
        return "PONG"

    if comando.startswith("ECHO "):
        # tolgo echo e il primo spazio
        # gli altri spazi devono rimanere
        return comando[5:]

    if comando.startswith("SET "):
        resto = comando[4:]

        # split key and value only at the first space
        chiave, spazio, valore = resto.partition(" ")

        if chiave == "" or spazio == "" or valore == "":
            return "ERR"

        with blocco:
            dati[chiave] = valore

        return "OK"

    if comando.startswith("GET "):
        chiave = comando[4:]

        # la chiave non può essere vuota o contenere spazi
        if chiave == "" or " " in chiave:
            return "ERR"

        with blocco:
            valore = dati.get(chiave, "NOT_FOUND")

        return valore

    # unknown command
    return "ERR"


def gestisci_client(client, indirizzo):
    print("client  collegato:", indirizzo)

    try:
        with client:
            # leggo i byte come se fossero un file
            with client.makefile("rb") as lettore:
                while True:
                    riga = lettore.readline()

                    # no more data from client
                    if not riga:
                        break

                    # se manca il terminatore il comando è incompleto
                    if not riga.endswith(b"\n"):
                        break

                    try:
                        # tolgo solo il carattere finale di nuova riga
                        comando = riga[:-1].decode("ascii")

                        print("Ricevuto:", repr(comando))
                        risposta = rispondi(comando)

                    except UnicodeDecodeError:
                        risposta = "ERR"

                    # every response needs a newline
                    messaggio = risposta + "\n"
                    client.sendall(messaggio.encode("ascii"))

    except OSError as errore:
        print("Errore con ill client:", errore)

    finally:
        print("Client disconnesso:", indirizzo)


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        # ascolto anche sull'interfaccia della vpn
        server.bind(("0.0.0.0", 9001))
        server.listen()

        print("Server in ascolto sulla porta 9001...")

        try:
            while True:
                # wait for a new client
                client, indirizzo = server.accept()

                # ogni client ha un thread così gli altri non aspettano
                lavoro = threading.Thread(
                    target=gestisci_client,
                    args=(client, indirizzo),
                    daemon=True
                )
                lavoro.start()

        except KeyboardInterrupt:
            # stop with ctrl+c
            print("\nServer arrestato")


if __name__ == "__main__":
    main()