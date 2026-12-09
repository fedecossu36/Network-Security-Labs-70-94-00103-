from scapy.all import rdpcap
from scapy.layers.bluetooth4LE import BTLE
from scapy.layers.bluetooth import ATT_Hdr

# Leggo il file della cattura
pacchetti = rdpcap("capture-8 (3).pcap")

# Valori che ho trovato prima su Wireshark
indirizzo_accesso = 0xe95fa455
handle_log = 0x0030

# Stampo il numero totale dei pacchetti
print("Pacchetti totali:", len(pacchetti))

# Contatore delle notifiche
contatore = 0

# Dizionario vuoto dove salvo i frammenti del log
frammenti = {}

# Scorro tutti i pacchetti della cattura
for pacchetto in pacchetti:

    # Salto i pacchetti che non contengono BLE o ATT
    if BTLE not in pacchetto or ATT_Hdr not in pacchetto:
        continue

    # Considero solo la connessione del sensore MeetingRoom
    if pacchetto[BTLE].access_addr != indirizzo_accesso:
        continue

    # Considero solo le notifiche, che hanno opcode 0x1b
    if pacchetto[ATT_Hdr].opcode != 0x1b:
        continue

    # Prendo i dati contenuti nel pacchetto ATT
    dati = bytes(pacchetto[ATT_Hdr].payload)

    # I primi due byte rappresentano l'handle
    handle = int.from_bytes(dati[:2], "little")

    # Salto i pacchetti che non appartengono al Log Data
    if handle != handle_log:
        continue

    # Aumento il contatore delle notifiche trovate
    contatore += 1

    # Il terzo e il quarto byte sono il numero di sequenza
    sequenza = int.from_bytes(dati[2:4], "little")

    # Tutti i byte successivi contengono il testo
    testo = dati[4:]

    # Salvo il testo nel dizionario usando la sequenza come chiave
    # Se una sequenza è già presente, viene sovrascritta
    # In questo modo elimino i duplicati
    frammenti[sequenza] = testo

# Stampo i risultati ottenuti
print("Notifiche Log Data:", contatore)
print("Frammenti unici:", len(frammenti))
print("Duplicati eliminati:", contatore - len(frammenti))

# Metto in ordine i numeri di sequenza
sequenze_ordinate = sorted(frammenti)

# Stampo le sequenze per controllare che siano in ordine
print("Sequenze ordinate:", sequenze_ordinate)

# Controllo se manca qualche frammento
sequenze_mancanti = []

for numero in range(69):
    if numero not in frammenti:
        sequenze_mancanti.append(numero)

print("Sequenze mancanti:", sequenze_mancanti)

# Creo una variabile vuota dove metto tutti i frammenti
log_completo = b""

# Scorro le sequenze in ordine
for numero in sequenze_ordinate:

    # Aggiungo ogni frammento al log
    log_completo += frammenti[numero]

# Converto i byte in testo leggibile
log_completo = log_completo.decode("utf-8")

# Stampo tutto il log ricostruito
print("\nLog completo:")
print(log_completo)

log_completo = b""

for numero in sequenze_ordinate:
    log_completo += frammenti[numero]

log_decodificato = log_completo.decode("utf-8")

print(log_decodificato)