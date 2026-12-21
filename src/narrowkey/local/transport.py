"""Bounded local protocol with distinct agent and interactive owner sockets."""

import fcntl
import hashlib
import hmac
import json
import os
import socket
import struct
import subprocess  # nosec B404
import sys
import threading
import time

from .broker import Broker
from .catalog import STATE
from .schema import Error, dumps, fields, require, unique

VERSION = 2
LIMIT = 65536


def peer(sock):
    if sys.platform == "darwin":
        pid = sock.getsockopt(0, 2)  # LOCAL_PEERPID
        _, uid = struct.unpack_from("II", sock.getsockopt(0, 1, 128))  # LOCAL_PEERCRED
    else:
        pid, uid, _ = struct.unpack(
            "3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
    require(uid == os.getuid() and pid > 0, "wrong_peer")
    # Absolute binary and kernel-supplied integer PID only. No client strings.
    tty = subprocess.check_output(  # noqa: S603  # nosec B603
        ["/bin/ps", "-p", str(pid), "-o", "tty="], timeout=3, text=True
    ).strip()
    require(tty, "unknown_peer")
    return pid, tty


def send(sock, data):
    raw = dumps(data).encode()
    sock.sendall(struct.pack("!I", len(raw)) + raw)


def receive(sock, limit=LIMIT):
    def read(count):
        data = bytearray()
        while len(data) < count:
            chunk = sock.recv(count - len(data))
            if not chunk:
                raise EOFError
            data.extend(chunk)
        return data

    (length,) = struct.unpack("!I", read(4))
    require(0 < length <= limit, "invalid_size")
    return json.loads(read(length), object_pairs_hook=unique)


def request(sock, op, data):
    send(sock, {"version": VERSION, "op": op, "data": data})
    return receive(sock, 2**22)


def connect(owner=False):
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(135)
    try:
        sock.connect(str(STATE / ("owner" if owner else "broker")))
        peer(sock)
        return sock
    except Exception:
        sock.close()
        raise


def rpc(op, **data):
    with connect() as sock:
        return request(sock, op, data)


def verifier(code):
    return hashlib.sha256(code.encode()).hexdigest()


def admin(b, conn, source, op, data):
    with b.mutex:
        if op in ("pair", "enrol"):
            fields(data, "code")
            require(source[1] not in ("?", "??", "-"), "terminal_required")
            require(not b.owner, "already_paired")
            now = time.time()
            attempts = [n for n in b.get("failures") or [] if now - n < 60]
            require((b.get("paused_until") or 0) <= now, "rate_limited")
            code = data["code"]
            require(isinstance(code, str) and len(code) >= 32)
            if op == "enrol":
                require(not b.get("verifier"), "already_enrolled")
                b.put("channel", "terminal")
                b.put("verifier", verifier(code))
                return {"enrolled": True}
            if not hmac.compare_digest(b.get("verifier") or "", verifier(code)):
                b.put("failures", [*attempts, now])
                if len(attempts) >= 4:
                    b.put("paused_until", now + 60)
                raise Error("pairing_failed")
            b.put("channel", "terminal")
            b.owner = conn
            b.owner_tty = source[1]
            return {"paired": True}
        require(b.owner is conn, "not_paired")
        if op == "pair_client":
            return b.pair_client(data)
        if op == "next":
            fields(data)
            return b.challenge()
        fields(data, "request_id nonce allow", "key versions replacement")
        require(op == "answer" and type(data["allow"]) is bool)
        if data["request_id"] not in b.pending:
            return {"recorded": False, "error": "expired"}
        b.answer(
            data["request_id"],
            data["nonce"],
            data["allow"],
            data.get("key"),
            data.get("versions"),
            data.get("replacement"),
        )
        return {"recorded": True}


def handle(b, conn, owner):
    with conn:
        try:
            conn.settimeout(150 if owner else 10)
            source = peer(conn)
            while True:
                msg = receive(conn)
                fields(msg, "version op data")
                require(msg["version"] == VERSION and isinstance(msg["data"], dict))
                op = msg["op"]
                result = (
                    admin(b, conn, source, op, msg["data"])
                    if owner
                    else b.dispatch(op, msg["data"], source)
                )
                send(conn, result)
                if not owner:
                    return
        except EOFError, OSError:
            return
        except Exception as exc:
            send(conn, {"error": str(exc) if isinstance(exc, Error) else "invalid_request"})
        finally:
            if b.owner is conn:
                b.disconnect()


def listen(b, sock, owner):
    sock.settimeout(0.5)
    while not b.stopping and (not b.shutdown_after or b.shutdown_after > time.monotonic()):
        try:
            conn, _ = sock.accept()
        except TimeoutError:
            continue
        threading.Thread(target=handle, args=(b, conn, owner), daemon=True).start()


def serve():
    os.umask(0o077)
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(
        not STATE.is_symlink()
        and STATE.stat().st_uid == os.getuid()
        and STATE.stat().st_mode & 0o077 == 0,
        "unsafe_state",
    )
    with (STATE / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Error("broker_already_running") from None
        b = Broker(STATE / "journal.sqlite")
        require(b.get("schema") in (None, 1), "unsupported_state")
        b.put("schema", 1)
        if b.get("channel") == "desktop":
            b.put("channel", "terminal")
        with socket.socket(socket.AF_UNIX) as sock, socket.socket(socket.AF_UNIX) as owner:
            for listener, name in ((sock, "broker"), (owner, "owner")):
                path = STATE / name
                if path.is_socket():
                    path.unlink()
                listener.bind(str(path))
                listener.listen(32)
            thread = threading.Thread(target=listen, args=(b, owner, True), daemon=True)
            thread.start()
            listen(b, sock, False)
            thread.join()
            b.db.close()
