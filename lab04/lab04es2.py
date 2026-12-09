
import zlib

KEY = bytes.fromhex("8430dc89c2167947ab21b4")

def build_frame(opcode, counter, challenge_hex):
    challenge = bytes.fromhex(challenge_hex)

    if len(challenge) != 4:
        raise ValueError("La challenge deve essere di 4 byte")

    payload = (
        bytes([opcode])
        + counter.to_bytes(2, "little")
        + challenge
    )

    crc = zlib.crc32(payload).to_bytes(4, "little")
    plaintext = payload + crc

    encrypted = bytes(
        a ^ b for a, b in zip(plaintext, KEY)
    )

    return encrypted.hex()


# Verifica con il pacchetto 21 della cattura
if __name__ == "__main__":
    print(build_frame(0x02, 0x016d, "dc44bc02"))
