#!/usr/bin/env python3
"""Minimal FreeStyle TW server emulator (protocol level).

Usage:
    python3 server/emulator.py [--port 10001] [--bind 0.0.0.0]

It performs the reverse-engineered handshake, then decodes client packets and
logs them.  Game logic is intentionally left as stubs; the point is to have a
working reference for the wire protocol documented in docs/.
"""
import argparse
import json
import os
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from coder import Coder, handshake_payload, parse_handshake, HS_SKEY_MASK, HS_CKEY_MASK

M32 = 0xFFFFFFFF
HERE = os.path.dirname(os.path.abspath(__file__))
DISPATCH = json.load(open(os.path.join(HERE, 'dispatch.json')))


def pkt_name(pid):
    e = DISPATCH.get(str(pid))
    return f"{e['name']}" if e else '?'


class Conn(threading.Thread):
    def __init__(self, sock, addr):
        super().__init__(daemon=True)
        self.sock = sock
        self.addr = addr
        self.coder = Coder()
        self.encrypted = False
        self.alive = True

    # ---- low level -------------------------------------------------
    def recv_exact(self, n):
        buf = b''
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                return None
            buf += chunk
        return buf

    def send_raw(self, buf):
        self.sock.sendall(buf)

    def send_packet(self, pid, payload, plain_frame=False):
        if plain_frame or not self.encrypted:
            H = bytearray(8)
            struct.pack_into('<H', H, 4, pid)
            struct.pack_into('<H', H, 6, len(payload))
            self.send_raw(bytes(H) + payload)
        else:
            self.send_raw(self.coder.encode_sc(pid, payload))

    def read_packet(self):
        """Returns (pid, payload) or None on disconnect."""
        H = self.recv_exact(8)
        if H is None:
            return None
        if not self.encrypted:
            pid = H[4] | (H[5] << 8)
            length = H[6] | (H[7] << 8)
            payload = self.recv_exact(length) if length else b''
            if payload is None:
                return None
            return pid, payload
        # encrypted C->S: length lives at H[7] | H[4]<<8 (xor c2_key)
        length = ((H[7] | (H[4] << 8)) ^ self.coder.c2_key) & 0xFFFF
        rest = self.recv_exact(length) if length else b''
        if rest is None:
            return None
        pid, payload = self.coder.decode_cs(H + rest)
        return pid, payload

    # ---- handshake -------------------------------------------------
    def handshake(self):
        # 1. client sends packet 10 (plaintext)
        r = self.read_packet()
        if r is None:
            return False
        pid, payload = r
        print(f"[{self.addr}] <- {pid} {pkt_name(pid)} len={len(payload)}")
        if pid != 10:
            print(f"[{self.addr}] expected packet 10, got {pid}")
            return False

        # 2. server sends packet 11 with fresh keys
        skey = int.from_bytes(os.urandom(4), 'little')
        ckey = int.from_bytes(os.urandom(4), 'little')
        self.coder.init(skey, ckey)
        self.send_packet(11, handshake_payload(skey, ckey), plain_frame=True)
        print(f"[{self.addr}] -> 11 KEY_EXCHANGE skey={skey:#x} ckey={ckey:#x}")

        # 3. client sends packet 12 (still plaintext)
        r = self.read_packet()
        if r is None:
            return False
        pid, payload = r
        print(f"[{self.addr}] <- {pid} {pkt_name(pid)} len={len(payload)}")
        if pid != 12:
            print(f"[{self.addr}] expected packet 12, got {pid}")
            return False

        self.encrypted = True
        print(f"[{self.addr}] encryption enabled")
        return True

    # ---- main loop -------------------------------------------------
    def run(self):
        try:
            if not self.handshake():
                return
            while self.alive:
                r = self.read_packet()
                if r is None:
                    break
                pid, payload = r
                self.handle(pid, payload)
        except (ConnectionError, OSError, ValueError) as e:
            print(f"[{self.addr}] error: {e}")
        finally:
            self.alive = False
            try:
                self.sock.close()
            except OSError:
                pass
            print(f"[{self.addr}] disconnected")

    def handle(self, pid, payload):
        e = DISPATCH.get(str(pid), {})
        print(f"[{self.addr}] <- {pid} {e.get('name','?')} "
              f"handler={e.get('srv_handler')} len={len(payload)}")
        # --- login / cert sequence (protocol-level stubs) -----------------
        if pid == 1003:  # C2S_REQ_USERCERT
            self.send_packet(1004, struct.pack('<ii', 0, 0))  # iErrorCode, iBeginner
        elif pid == 1023:  # C2S_REQ_USERCERT2
            self.send_packet(1024, struct.pack('<i', 0))
        elif pid == 1013:  # C2S_REQ_USERLOGIN
            self.send_packet(1014, struct.pack('<ii', 0, 0))
        elif pid == 6038:  # C2S_USER_INFO_REQ
            self.send_packet(6039, struct.pack('<i', 0))  # S2C_USER_INFO_RES stub
        # default: no response.  Game logic goes here.


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--port', type=int, default=10001)
    ap.add_argument('--bind', default='0.0.0.0')
    args = ap.parse_args()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.bind, args.port))
    srv.listen(16)
    print(f"FreeStyle TW emulator listening on {args.bind}:{args.port}")
    try:
        while True:
            sock, addr = srv.accept()
            print(f"[{addr}] connected")
            Conn(sock, addr).start()
    except KeyboardInterrupt:
        print("shutting down")


if __name__ == '__main__':
    main()
