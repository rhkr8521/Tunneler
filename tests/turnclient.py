"""시험용 최소 TURN 클라이언트 (RFC 5766, UDP와 TCP/TLS)."""
import asyncio
import hashlib
import hmac
import os
import socket
import struct

MAGIC = 0x2112A442
ALLOCATE, REFRESH, PERMISSION, SEND, DATA = 0x0003, 0x0004, 0x0008, 0x0016, 0x0017


class TurnFailed(Exception):
    """args[0]은 STUN 오류 코드. 응답이 없으면 0."""


def xor_address(ip, port):
    raw = struct.unpack("!I", socket.inet_aton(ip))[0] ^ MAGIC
    return struct.pack("!BBHI", 0, 1, port ^ (MAGIC >> 16), raw)


def read_address(value):
    _, _, port, raw = struct.unpack("!BBHI", value[:8])
    return socket.inet_ntoa(struct.pack("!I", raw ^ MAGIC)), port ^ (MAGIC >> 16)


class Relay:
    def __init__(self, user, password):
        self.user, self.password = user, password
        self.realm = self.nonce = b""
        self.waiting, self.inbox = {}, asyncio.Queue()
        self.closed = asyncio.Event()

    async def open(self, host, port, tcp=False, ssl=None):
        loop = asyncio.get_running_loop()
        if tcp:
            reader, writer = await asyncio.open_connection(host, port, ssl=ssl)
            self.write, self.close = writer.write, writer.close
            self.task = loop.create_task(self._read(reader))
        else:
            relay = self

            class Protocol(asyncio.DatagramProtocol):
                def datagram_received(self, data, addr):
                    relay.feed(data)
            transport, _ = await loop.create_datagram_endpoint(Protocol, remote_addr=(host, port))
            self.write, self.close = transport.sendto, transport.close
        _, attrs = await self.request(ALLOCATE, [(0x0019, b"\x11\0\0\0")])
        self.address = read_address(attrs[0x0016])
        return self

    async def _read(self, reader):
        try:
            while True:
                head = await reader.readexactly(20)
                self.feed(head + await reader.readexactly(struct.unpack("!H", head[2:4])[0]))
        except (asyncio.IncompleteReadError, OSError):
            self.closed.set()

    def feed(self, packet):
        kind, length, _, tx = struct.unpack("!HHI12s", packet[:20])
        attrs, at = {}, 20
        while at < 20 + length:
            name, size = struct.unpack("!HH", packet[at:at + 4])
            attrs.setdefault(name, packet[at + 4:at + 4 + size])
            at += 4 + size + (-size % 4)
        if kind == DATA:
            self.inbox.put_nowait((read_address(attrs[0x0012]), attrs[0x0013]))
        elif tx in self.waiting and not self.waiting[tx].done():
            self.waiting[tx].set_result((kind, attrs))

    def packet(self, kind, attrs, sign):
        tx, body = os.urandom(12), b""
        if sign:
            attrs = [*attrs, (0x0006, self.user.encode()), (0x0014, self.realm), (0x0015, self.nonce)]
        for name, value in attrs:
            body += struct.pack("!HH", name, len(value)) + value + b"\0" * (-len(value) % 4)
        if sign:
            key = hashlib.md5(f"{self.user}:{self.realm.decode()}:{self.password}".encode()).digest()
            head = struct.pack("!HHI12s", kind, len(body) + 24, MAGIC, tx)
            body += struct.pack("!HH", 0x0008, 20) + hmac.new(key, head + body, hashlib.sha1).digest()
        return tx, struct.pack("!HHI12s", kind, len(body), MAGIC, tx) + body

    async def request(self, kind, attrs):
        for _ in range(3):  # 첫 401에서 realm과 nonce를 받고, 만료된 nonce(438)면 다시 보낸다
            tx, data = self.packet(kind, attrs, bool(self.nonce))
            future = self.waiting[tx] = asyncio.get_running_loop().create_future()
            self.write(data)
            try:
                answer, got = await asyncio.wait_for(future, 3)
            except asyncio.TimeoutError:
                raise TurnFailed(0) from None
            if answer & 0x0110 == 0x0100:
                return answer, got
            code = got[0x0009][2] * 100 + got[0x0009][3]
            if code in (401, 438) and (not self.nonce or code == 438):
                self.realm, self.nonce = got[0x0014], got[0x0015]
                continue
            raise TurnFailed(code)
        raise TurnFailed(code)

    async def permit(self, ip):
        await self.request(PERMISSION, [(0x0012, xor_address(ip, 0))])

    def send(self, address, data):
        self.write(self.packet(SEND, [(0x0012, xor_address(*address)), (0x0013, data)], False)[1])

    async def refresh(self):
        await self.request(REFRESH, [(0x000D, struct.pack("!I", 600))])
