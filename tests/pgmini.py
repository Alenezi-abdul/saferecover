"""
TEST ONLY. A tiny PostgreSQL client (wire protocol v3, trust auth,
unix socket) used because psycopg could not be installed in the
test machine. It looks like a DB-API driver to saferecover.
In production use psycopg 3 or psycopg2.
"""

import socket
import struct

_CONVERT = {16: lambda v: v == "t", 20: int, 21: int, 23: int,
            700: float, 701: float, 1700: float}


def _literal(v):
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "TRUE" if v else "FALSE"
    if isinstance(v, (int, float)):
        return repr(v)
    return "'" + str(v).replace("'", "''") + "'"


class Error(Exception):
    pass


class Cursor:
    def __init__(self, conn):
        self.conn, self.description, self._rows = conn, None, []

    def execute(self, sql, params=None):
        if params:
            sql = sql % tuple(_literal(p) for p in params)
        self.description, self._rows = self.conn._query(sql)

    def fetchall(self):
        return self._rows

    def close(self):
        pass


class Connection:
    autocommit = True

    def __init__(self, socket_dir="/tmp/pg", port=5432, user="postgres", dbname="postgres"):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(f"{socket_dir}/.s.PGSQL.{port}")
        body = struct.pack("!I", 196608)
        for k, v in (("user", user), ("database", dbname)):
            body += k.encode() + b"\0" + v.encode() + b"\0"
        body += b"\0"
        self.s.sendall(struct.pack("!I", len(body) + 4) + body)
        while True:
            t, payload = self._msg()
            if t == b"R" and struct.unpack("!I", payload[:4])[0] != 0:
                raise Error("only trust auth is supported in this test client")
            if t == b"E":
                raise Error(payload)
            if t == b"Z":
                break

    def _recv(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.s.recv(n - len(buf))
            if not chunk:
                raise Error("connection closed")
            buf += chunk
        return buf

    def _msg(self):
        t = self._recv(1)
        n = struct.unpack("!I", self._recv(4))[0]
        return t, self._recv(n - 4)

    def _query(self, sql):
        data = sql.encode() + b"\0"
        self.s.sendall(b"Q" + struct.pack("!I", len(data) + 4) + data)
        desc, oids, rows, err = None, [], [], None
        while True:
            t, p = self._msg()
            if t == b"T":
                n = struct.unpack("!H", p[:2])[0]
                pos, desc = 2, []
                for _ in range(n):
                    end = p.index(b"\0", pos)
                    name = p[pos:end].decode()
                    pos = end + 1
                    oid = struct.unpack("!I", p[pos + 6:pos + 10])[0]
                    pos += 18
                    desc.append((name,))
                    oids.append(oid)
            elif t == b"D":
                n = struct.unpack("!H", p[:2])[0]
                pos, row = 2, []
                for i in range(n):
                    ln = struct.unpack("!i", p[pos:pos + 4])[0]
                    pos += 4
                    if ln == -1:
                        row.append(None)
                    else:
                        v = p[pos:pos + ln].decode()
                        pos += ln
                        row.append(_CONVERT.get(oids[i], str)(v))
                rows.append(tuple(row))
            elif t == b"E":
                err = p
            elif t == b"Z":
                break
        if err:
            fields = dict((f[:1], f[1:]) for f in err.split(b"\0") if f)
            raise Error(fields.get(b"M", err).decode())
        return desc, rows

    def cursor(self):
        return Cursor(self)

    def close(self):
        try:
            self.s.sendall(b"X" + struct.pack("!I", 4))
        finally:
            self.s.close()
