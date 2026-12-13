#!/usr/bin/env python3
"""Send one WebSocket echo request through the Cloudflare edge."""
import base64
import os
import socket
import ssl
import struct
import sys

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def read_exact(connection, length):
    data = b""
    while len(data) < length:
        chunk = connection.recv(length - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


def read_frame(connection):
    first, second = read_exact(connection, 2)
    opcode = first & 0x0F
    length = second & 0x7F
    if length == 126:
        length = struct.unpack(">H", read_exact(connection, 2))[0]
    elif length == 127:
        length = struct.unpack(">Q", read_exact(connection, 8))[0]
    mask = read_exact(connection, 4) if second & 0x80 else None
    payload = read_exact(connection, length)
    if mask:
        payload = bytes(value ^ mask[index % 4]
                        for index, value in enumerate(payload))
    return opcode, payload


def send_text(connection, text):
    payload = text.encode()
    mask = os.urandom(4)
    header = bytes([0x81])
    if len(payload) < 126:
        header += bytes([0x80 | len(payload)])
    elif len(payload) < 65536:
        header += bytes([0x80 | 126]) + struct.pack(">H", len(payload))
    else:
        header += bytes([0x80 | 127]) + struct.pack(">Q", len(payload))
    masked = bytes(value ^ mask[index % 4]
                   for index, value in enumerate(payload))
    connection.sendall(header + mask + masked)


def main():
    if len(sys.argv) < 3:
        print("usage: ws_client.py HOST IP [PATH]", file=sys.stderr)
        return 2
    host, address = sys.argv[1], sys.argv[2]
    path = sys.argv[3] if len(sys.argv) > 3 else "/ws"
    context = ssl.create_default_context()
    with socket.create_connection((address, 443), timeout=20) as raw:
        with context.wrap_socket(raw, server_hostname=host) as connection:
            key = base64.b64encode(os.urandom(16)).decode()
            request = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            )
            connection.sendall(request.encode())
            response = b""
            while b"\r\n\r\n" not in response:
                chunk = connection.recv(4096)
                if not chunk:
                    raise ConnectionError("handshake closed")
                response += chunk
            if b" 101 " not in response.split(b"\r\n", 1)[0]:
                print(response.split(b"\r\n", 1)[0].decode(errors="replace"),
                      file=sys.stderr)
                return 1
            for message in ("ping", "hello over websocket"):
                send_text(connection, message)
                opcode, payload = read_frame(connection)
                if opcode != 0x1 or payload.decode() != message:
                    print(f"unexpected echo opcode={opcode} payload={payload!r}",
                          file=sys.stderr)
                    return 1
                print(f"echo: {payload.decode()}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"websocket test failed: {error}", file=sys.stderr)
        raise SystemExit(1)
