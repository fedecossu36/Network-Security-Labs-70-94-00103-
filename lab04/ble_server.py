
import socket
import zlib
from lab04es2 import build_frame, KEY

HOST = "0.0.0.0"
PORT = 9101

# Superiore al massimo contatore della cattura (375)
counter = 12000

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen()

    print(f"Server BLE in ascolto sulla porta {PORT}")

    while True:
        conn, address = server.accept()

        with conn:
            conn.settimeout(20)
            reader = conn.makefile("r", encoding="ascii")

            try:
                line = reader.readline().strip()
                print("Ricevuto:", line)

                parts = line.split()

                if len(parts) != 3:
                    print("Formato non valido")
                    continue

                if parts[0] != "NOTIFY" or parts[1].lower() != "0x0022":
                    print("Notifica inattesa")
                    continue

                challenge = parts[2].removeprefix("0x")

                # Il generatore valida i 4 byte della challenge
                frame = build_frame(0x01, counter, challenge)

                message = f"WRITE 0x0025 {frame}\n"
                conn.sendall(message.encode("ascii"))

                print("Counter:", counter)
                print("Challenge:", challenge)
                print("Inviato:", message.strip())

                # Ogni nuova connessione usa un counter maggiore
                counter += 10

                response = reader.readline().strip()
                print("Risposta:", response)

                fields = response.split()

                if len(fields) == 3 and fields[0] == "NOTIFY" and fields[1].lower() == "0x0027":
                    encrypted = bytes.fromhex(fields[2].removeprefix("0x"))
                    if len(encrypted) == len(KEY):
                        decoded = bytes(a ^ b for a, b in zip(encrypted, KEY))
                        crc_ok = zlib.crc32(decoded[:7]).to_bytes(4, "little") == decoded[7:]
                        print("Status:", hex(decoded[0]), "CRC valido:", crc_ok)

            except (ValueError, OSError) as exc:
                print("Errore:", exc)
