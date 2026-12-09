
import struct

encrypted = {}

with open("capture-8 (2).pcap", "rb") as f:
    f.read(24)  # Header globale PCAP

    for number in range(1, 1265):
        _, _, size, _ = struct.unpack("<IIII", f.read(16))
        frame = f.read(size)

        if number in (192, 375):
            rtlen = int.from_bytes(frame[2:4], "little")
            encrypted[number] = frame[rtlen + 32:-8]

with open("expense-form.txt", "rb") as f:
    known = f.read()

# Salta i 48 byte degli header LLC/IP/TCP
c1 = encrypted[192][48:]
c2 = encrypted[375][48:]

plaintext = bytes(a ^ b ^ c for a, b, c in zip(c1, c2, known))

print(plaintext.decode("ascii"))
