#!/usr/bin/env python3
"""coturn 대신 설정에 적힌 포트만 열어 둔다. 인증 공유처럼 중계가 필요 없는 시험에 쓴다."""
import socket
import sys
import threading

if "--help" in sys.argv:
    sys.exit(0)
config = {}
for line in open(sys.argv[sys.argv.index("-c") + 1]):
    key, _, value = line.strip().partition("=")
    config.setdefault(key, []).append(value)


def serve(address, port):
    with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((address, int(port)))
        s.listen()
        while True:
            s.accept()[0].close()


threads = [threading.Thread(target=serve, args=a) for a in (
    *((ip, config["listening-port"][0]) for ip in config["listening-ip"]), ("127.0.0.1", config["cli-port"][0]))]
for t in threads:
    t.start()
