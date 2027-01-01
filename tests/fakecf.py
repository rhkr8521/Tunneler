"""시험용 Cloudflare: DNS API와, 그 레코드로 답하는 작은 DNS 서버.

  python fakecf.py <API 포트> <DNS 포트> <도메인> [도메인...]   토큰은 TOKEN
"""
import asyncio
import itertools
import struct
import sys

from aiohttp import web

TOKEN = "cf-test-token-0123456789abcdef"


class FakeCloudflare:
    def __init__(self, *zones):
        self.zones = {f"zone{i}": name for i, name in enumerate(zones)}
        self.records, self.ids, self.calls, self.deny = {}, itertools.count(1), [], ""
        self.app = web.Application()
        self.app.router.add_route("*", "/{path:.*}", self.handle)

    def add(self, name, kind, content, **extra):
        zone = max((z for z, n in self.zones.items() if name.endswith(n)), key=lambda z: len(self.zones[z]))
        record = {"id": f"rec{next(self.ids)}", "zone": zone, "name": name, "type": kind, "content": content,
                  "proxied": False, "ttl": 1, "comment": None, **extra}
        self.records[record["id"]] = record
        return record

    def named(self, name):
        return [r for r in self.records.values() if r["name"] == name]

    def of(self, name):
        return [(r["type"], r["content"], r["proxied"]) for r in self.named(name)]

    async def handle(self, request):
        def fail(status, message):
            return web.json_response({"success": False, "errors": [{"code": 1, "message": message}]}, status=status)
        self.calls.append(f"{request.method} /{request.match_info['path']}")
        if request.match_info["path"] == "cdn-cgi/trace":
            return web.Response(text="fl=1\nip=203.0.113.9\nts=1\n")
        if request.headers.get("Authorization") != f"Bearer {TOKEN}":
            return fail(403, "Invalid API Token")
        parts, query = request.match_info["path"].split("/"), request.query
        if parts == ["zones"]:
            names, page = list(self.zones.items()), int(query.get("page", 1))
            size = 2  # 여러 쪽으로 나뉘는 경우를 시험한다
            return web.json_response({"success": True, "result": [{"id": i, "name": n} for i, n in names[(page - 1) * size:page * size]],
                                      "result_info": {"total_pages": -(-len(names) // size)}})
        zone, record = parts[1], self.records.get(parts[3]) if len(parts) > 3 else None
        if self.deny and request.method in self.deny:
            return fail(403, "Authentication error")
        if len(parts) > 3 and not record:
            return fail(404, "Record does not exist.")
        if request.method == "GET":
            result = record or [r for r in self.records.values() if r["zone"] == zone
                                and query.get("name", r["name"]) == r["name"] and query.get("type", r["type"]) == r["type"]]
        elif request.method == "DELETE":
            result = self.records.pop(record["id"])
        else:
            body = await request.json()
            if request.method == "POST":
                address = ("A", "AAAA", "CNAME")
                same = [r for r in self.named(body["name"]) if r["type"] in address]
                if body["type"] in address and any("CNAME" in (body["type"], r["type"]) or (r["type"], r["content"]) == (body["type"], body["content"]) for r in same):
                    return fail(400, "An A, AAAA, or CNAME record with that host already exists.")
                record = self.add(body["name"], body["type"], body["content"])
            record.update(body)
            result = record
        return web.json_response({"success": True, "errors": [], "result": result})

    def answer(self, packet):
        """A는 항상 127.0.0.1, TXT는 등록된 레코드로 답한다."""
        labels, at = [], 12
        while packet[at]:
            labels.append(packet[at + 1:at + 1 + packet[at]].decode())
            at += packet[at] + 1
        question, kind = packet[12:at + 5], struct.unpack("!H", packet[at + 1:at + 3])[0]
        name, data = ".".join(labels).lower(), []
        if kind == 16:
            data = [bytes([len(r["content"])]) + r["content"].encode() for r in self.named(name) if r["type"] == "TXT"]
        elif kind == 1:
            data = [bytes([127, 0, 0, 1])]
        body = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 1, len(d)) + d for d in data)
        return packet[:2] + b"\x85\x80" + struct.pack("!HHHH", 1, len(data), 0, 0) + question + body

    async def dns(self, reader, writer):  # Pebble은 TCP로 묻는다
        try:
            while True:
                packet = self.answer(await reader.readexactly(struct.unpack("!H", await reader.readexactly(2))[0]))
                writer.write(struct.pack("!H", len(packet)) + packet)
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()


async def main(api_port, dns_port, *zones):
    fake = FakeCloudflare(*zones)
    runner = web.AppRunner(fake.app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", int(api_port)).start()
    await asyncio.start_server(fake.dns, "127.0.0.1", int(dns_port))
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main(*sys.argv[1:]))
