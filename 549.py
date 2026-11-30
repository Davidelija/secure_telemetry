import can, cantools
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from Crypto.Cipher import AES
import numpy as np
import struct
import can
import isotp
from Crypto.Cipher import AES

NONCE_LEN = 12

key = AESGCM.generate_key(bit_length=256)
aesgcm = AESGCM(key)

def encrypt(msg: can.Message) -> bytes:
    dlc = msg.dlc
    frame = struct.pack(f">IB{dlc}s", msg.arbitration_id, dlc, bytes(msg.data[:dlc]))

    nonce = os.urandom(NONCE_LEN)
    return nonce + aesgcm.encrypt(nonce, frame, None)

def decrypt(blob: bytes) -> can.Message:
    nonce, ct_and_tag = blob[:NONCE_LEN], blob[NONCE_LEN:]
    frame = aesgcm.decrypt(nonce, ct_and_tag, None)

    can_id, dlc = struct.unpack_from(">IB", frame)
    data = frame[5:5 + dlc]
    return can.Message( arbitration_id=can_id, dlc=dlc, data=data, is_extended_id=can_id > 0x7FF)

tx_bus = can.Bus(interface="virtual", channel="vbus")
rx_bus = can.Bus(interface="virtual", channel="vbus")

tx_addr = isotp.Address(isotp.AddressingMode.Normal_11bits, txid=0x700, rxid=0x708)
rx_addr = isotp.Address(isotp.AddressingMode.Normal_11bits, txid=0x708, rxid=0x700)

params = {
    "stmin": 0,
    "blocksize": 0,
    "tx_padding": 0x00,
    "blocking_send": False,
}

def on_error(e):
    print("ISO-TP error:", e)

tx_stack = isotp.CanStack(tx_bus, address=tx_addr, params=params, error_handler=on_error)
rx_stack = isotp.CanStack(rx_bus, address=rx_addr, params=params, error_handler=on_error)

tx_stack.start()
rx_stack.start()

try:
    original = can.Message(
        arbitration_id=0x01,
        data=[0xDE, 0xAD, 0xBE, 0xEF],
        is_extended_id=False
    )
    
    blob = encrypt(original)
    print(f"Sending {len(blob)} encrypted bytes over ISO-TP")

    tx_stack.send(blob)

    received = rx_stack.recv(block=True, timeout=2)
    if received is None:
        raise TimeoutError("No ISO-TP payload received")

    msg = decrypt(bytes(received))
    print("Decrypted:", msg)
finally:
    tx_stack.stop()
    rx_stack.stop()
    tx_bus.shutdown()
    rx_bus.shutdown()
