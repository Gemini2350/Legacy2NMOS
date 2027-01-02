"""Minimal Ember+ consumer: S101 framing + BER/Glow over TCP.

Ember+ is Lawo's open control protocol. Transport is S101 (a HDLC-like framing
with byte stuffing and a CRC-16/CCITT) over TCP (default port 9000); the payload
is a BER-encoded "Glow" tree of Nodes, Parameters and Commands.

This is a from-scratch consumer implementation (no maintained PyPI library
exists). It supports what the gateway needs:
  - connect / keepalive
  - GetDirectory to walk the tree (lazy, node by node)
  - read parameter values
  - set a parameter value

The Glow encoding follows the Ember+ / libember "GlowDTD": application tags on
[APPLICATION n] with universal SEQUENCE/SET containers.
"""

from __future__ import annotations

import math
import socket
import struct

# --- S101 framing ---------------------------------------------------------

_BOF = 0xFE          # begin of frame
_EOF = 0xFF          # end of frame
_CE = 0xFD           # escape
_XOR = 0x20
_INV = 0xF8          # bytes >= this must be escaped

S101_SLOT = 0x00
MSG_EMBER = 0x0E
CMD_PAYLOAD = 0x00
CMD_KEEPALIVE_REQ = 0x01
CMD_KEEPALIVE_RSP = 0x02
DTD_GLOW = 0x01


def _crc16(data: bytes) -> int:
    """The S101 checksum: CRC-16 with the reflected CCITT polynomial (0x8408),
    start 0xFFFF, inverted at the end (CRC-16/X-25). A device drops a frame
    whose checksum is wrong without a word — checked against a Lawo device,
    which answers the keepalive `fe 00 0e 01 01 94 e4 ff`."""
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc ^ 0xFFFF


def _escape(data: bytes) -> bytes:
    out = bytearray()
    for b in data:
        if b >= _INV:
            out.append(_CE)
            out.append(b ^ _XOR)
        else:
            out.append(b)
    return bytes(out)


def s101_encode(payload: bytes, command: int = CMD_PAYLOAD,
                glow_ver=(0x1F, 0x02)) -> bytes:   # minor, major
    """Wrap a BER payload in a single S101/EmBER frame."""
    body = bytearray()
    body.append(S101_SLOT)
    body.append(MSG_EMBER)
    body.append(command)
    body.append(0x01)              # version
    if command == CMD_PAYLOAD:
        body.append(0xC0)          # flags: first+last packet (single frame)
        body.append(DTD_GLOW)
        body.append(0x02)          # app-bytes count
        body.append(glow_ver[0])
        body.append(glow_ver[1])
        body += payload
    # CRC over the (unescaped) body
    crc = _crc16(body)
    framed = _escape(bytes(body)) + _escape(struct.pack("<H", crc))
    return bytes([_BOF]) + framed + bytes([_EOF])


def keepalive_response() -> bytes:
    return s101_encode(b"", command=CMD_KEEPALIVE_RSP)


class S101Decoder:
    """Reassembles S101 frames from a TCP byte stream. Yields BER payloads."""

    def __init__(self):
        self._buf = bytearray()
        self._in_frame = False
        self._escape = False
        self._parts = bytearray()      # a payload that comes in several packets

    def feed(self, data: bytes):
        frames = []
        for b in data:
            if b == _BOF:
                self._buf.clear()
                self._in_frame = True
                self._escape = False
                continue
            if not self._in_frame:
                continue
            if b == _EOF:
                frame = bytes(self._buf)
                self._in_frame = False
                out = self._parse_frame(frame)
                if out is not None and out[0] == CMD_PAYLOAD and len(frame) > 6:
                    # flags: 0x80 first packet, 0x40 last; a long answer is
                    # split over several packets and is one payload
                    flags = frame[4]
                    if flags & 0x80:
                        self._parts.clear()
                    self._parts += out[1]
                    if flags & 0x40:
                        frames.append((CMD_PAYLOAD, bytes(self._parts)))
                        self._parts.clear()
                elif out is not None:
                    frames.append(out)
                continue
            if b == _CE:
                self._escape = True
                continue
            self._buf.append(b ^ _XOR if self._escape else b)
            self._escape = False
        return frames

    @staticmethod
    def _parse_frame(frame: bytes):
        """Return (command, payload) or None. CRC already stripped/checked."""
        if len(frame) < 4:
            return None
        body, crc_bytes = frame[:-2], frame[-2:]
        got = struct.unpack("<H", crc_bytes)[0]
        if _crc16(body) != got:
            return None
        # body: slot, msg, command, version, [flags, dtd, appbytes.., payload]
        command = body[2]
        if command != CMD_PAYLOAD:
            return (command, b"")
        appbytes = body[6] if len(body) > 6 else 0
        payload = body[7 + appbytes:]
        return (command, payload)


# --- BER (subset for Glow) ------------------------------------------------

# BER tag classes
UNIVERSAL, APPLICATION, CONTEXT = 0x00, 0x40, 0x80
CONSTRUCTED = 0x20

# Universal tags
U_INT, U_OCTSTR, U_NULL, U_OID, U_REAL = 2, 4, 5, 6, 9
U_BOOL, U_UTF8, U_RELOID = 1, 12, 13
U_SEQ, U_SET = 16, 17


def _enc_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    out = []
    while n:
        out.insert(0, n & 0xFF)
        n >>= 8
    return bytes([0x80 | len(out)]) + bytes(out)


def _enc_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _enc_len(len(value)) + value


def _enc_int(v: int) -> bytes:
    if v == 0:
        return b"\x00"
    n = v.to_bytes((v.bit_length() + 8) // 8, "big", signed=True)
    return n


def enc_context(number: int, inner: bytes) -> bytes:
    """[context number] constructed wrapper around one inner TLV."""
    return _enc_tlv(CONTEXT | CONSTRUCTED | number, inner)


def enc_int_value(number: int, v: int) -> bytes:
    return enc_context(number, _enc_tlv(U_INT, _enc_int(v)))


def _read_len(buf: bytes, i: int):
    first = buf[i]
    i += 1
    if first < 0x80:
        return first, i
    nb = first & 0x7F
    n = int.from_bytes(buf[i:i + nb], "big")
    return n, i + nb


def ber_parse(buf: bytes, i: int = 0, end: int | None = None):
    """Yield (tag, is_constructed, number, value_bytes, next_index)."""
    if end is None:
        end = len(buf)
    items = []
    while i < end:
        tag = buf[i]
        i += 1
        cls = tag & 0xC0
        constructed = bool(tag & CONSTRUCTED)
        number = tag & 0x1F
        length, i = _read_len(buf, i)
        value = buf[i:i + length]
        items.append((cls, constructed, number, value))
        i += length
    return items


def dec_int(value: bytes) -> int:
    return int.from_bytes(value, "big", signed=True) if value else 0


def dec_utf8(value: bytes) -> str:
    return value.decode("utf-8", errors="replace")


def dec_value(number: int, value: bytes):
    """Decode a Glow parameter value (universal-typed inner)."""
    if number == U_INT:
        return dec_int(value)
    if number == U_UTF8:
        return dec_utf8(value)
    if number == U_BOOL:
        return bool(value and value[0])
    if number == U_OCTSTR:
        return value
    if number == U_REAL:
        return _dec_real(value)
    return value


def _dec_real(value: bytes) -> float:
    """A REAL as Ember+ devices write it (libember): the exponent is the
    IEEE one and the mantissa carries its leading 1 with the trailing zeros
    dropped — 1.1b x 2^4 = 24.0 is `80 04 03`. That is not X.690, which would
    read those bytes as 3 x 2^4 = 48. Checked against an A__mic8: its gain
    offset reads 24, its analog system level."""
    if not value:
        return 0.0
    first = value[0]
    if first == 0x40:
        return float("inf")
    if first == 0x41:
        return float("-inf")
    if first & 0x80:  # binary encoding
        sign = -1 if first & 0x40 else 1
        exp_len = (first & 0x03) + 1
        exp = int.from_bytes(value[1:1 + exp_len], "big", signed=True)
        mant = int.from_bytes(value[1 + exp_len:], "big")
        if not mant:
            return 0.0
        return sign * mant * (2.0 ** (exp - (mant.bit_length() - 1)))
    try:
        return float(value.decode("ascii"))
    except ValueError:
        return 0.0


def _enc_real(value: float) -> bytes:
    """The same encoding, for a value written to a device."""
    value = float(value)
    if value == 0.0:
        return b""
    mant, exp = math.frexp(abs(value))          # 0.5 <= mant < 1
    whole = int(mant * (1 << 53))
    while not whole & 1:
        whole >>= 1
    exp -= 1                                    # as 1.xxx x 2^exp
    size = 1 if -128 <= exp <= 127 else 2
    return (bytes([0x80 | (0x40 if value < 0 else 0) | (size - 1)])
            + exp.to_bytes(size, "big", signed=True)
            + whole.to_bytes((whole.bit_length() + 7) // 8, "big"))


# --- Glow application tags (from GlowDTD) ---------------------------------

G_PARAMETER = 1
G_COMMAND = 2
G_NODE = 3
G_ELEMENT_COLLECTION = 4
G_STRING_INT_PAIR = 7
G_QUALIFIED_PARAMETER = 9
G_QUALIFIED_NODE = 10
G_ROOT_ELEMENT_COLLECTION = 11
G_FUNCTION = 19
G_QUALIFIED_FUNCTION = 20


def _oid_to_str(value: bytes) -> str:
    # RELATIVE-OID: base-128 encoded sub-identifiers
    parts, n = [], 0
    for b in value:
        n = (n << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(str(n))
            n = 0
    return ".".join(parts)


def enc_reloid(path: str) -> bytes:
    out = bytearray()
    for part in path.split("."):
        n = int(part)
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.insert(0, (n & 0x7F) | 0x80)
            n >>= 7
        out += bytes(chunk)
    return bytes(out)


def cmd_getdirectory() -> bytes:
    """A Command(number=32 GetDirectory) element."""
    # Command ::= [APPLICATION 2] SEQUENCE { number [0] INTEGER, ... }
    inner = enc_int_value(0, 32)  # number = GetDirectory
    return _enc_tlv(APPLICATION | CONSTRUCTED | G_COMMAND, inner)


G_ROOT = 0      # [APPLICATION 0]: every Glow message is wrapped in it


def _root(collection: bytes) -> bytes:
    return _enc_tlv(APPLICATION | CONSTRUCTED | G_ROOT, collection)


def root_getdirectory() -> bytes:
    """Root collection carrying a single GetDirectory command."""
    element = _enc_tlv(CONTEXT | CONSTRUCTED | 0, cmd_getdirectory())
    return _root(_enc_tlv(APPLICATION | CONSTRUCTED | G_ROOT_ELEMENT_COLLECTION, element))


def qualified_getdirectory(path: str) -> bytes:
    """GetDirectory on a QualifiedNode at `path` (dotted, e.g. "1.2")."""
    qn_inner = bytearray()
    qn_inner += enc_context(0, _enc_tlv(U_RELOID, enc_reloid(path)))  # path
    children = _enc_tlv(APPLICATION | CONSTRUCTED | G_ELEMENT_COLLECTION,
                        _enc_tlv(CONTEXT | CONSTRUCTED | 0, cmd_getdirectory()))
    qn_inner += enc_context(2, children)  # children [2]
    qn = _enc_tlv(APPLICATION | CONSTRUCTED | G_QUALIFIED_NODE, bytes(qn_inner))
    element = _enc_tlv(CONTEXT | CONSTRUCTED | 0, qn)
    return _root(_enc_tlv(APPLICATION | CONSTRUCTED | G_ROOT_ELEMENT_COLLECTION, element))


G_INVOCATION = 22
G_INVOCATION_RESULT = 23


def enc_invocation(args) -> bytes:
    """Invocation ::= [APP 22] SEQ { arguments [1] SEQ OF value }.

    args: list of (value, universal_tag) pairs.
    """
    seq = bytearray()
    for value, tag in args:
        seq += _enc_tlv(CONTEXT | CONSTRUCTED | 0, _enc_tlv(tag, _encode_scalar(value, tag)))
    inner = enc_context(1, _enc_tlv(U_SEQ | CONSTRUCTED, bytes(seq)))
    return _enc_tlv(APPLICATION | CONSTRUCTED | G_INVOCATION, inner)


def cmd_invoke(args) -> bytes:
    inner = enc_int_value(0, 33)                 # number = Invoke
    inner += enc_context(2, enc_invocation(args))
    return _enc_tlv(APPLICATION | CONSTRUCTED | G_COMMAND, inner)


def qualified_invoke(path: str, args) -> bytes:
    """Invoke a function at `path` with `args` (list of (value, tag))."""
    children = _enc_tlv(APPLICATION | CONSTRUCTED | G_ELEMENT_COLLECTION,
                        _enc_tlv(CONTEXT | CONSTRUCTED | 0, cmd_invoke(args)))
    qf_inner = enc_context(0, _enc_tlv(U_RELOID, enc_reloid(path))) \
        + enc_context(2, children)
    qf = _enc_tlv(APPLICATION | CONSTRUCTED | G_QUALIFIED_FUNCTION, bytes(qf_inner))
    element = _enc_tlv(CONTEXT | CONSTRUCTED | 0, qf)
    return _root(_enc_tlv(APPLICATION | CONSTRUCTED | G_ROOT_ELEMENT_COLLECTION, element))


def parse_invocation_result(payload: bytes):
    """Return (success: bool, values: list) from an InvocationResult, or None."""
    for cls, cons, num, val in ber_parse(payload):
        if cls == APPLICATION and num in (G_ROOT, G_ROOT_ELEMENT_COLLECTION):
            r = parse_invocation_result(val)
            if r is not None:
                return r
        elif cls == CONTEXT and cons:
            r = parse_invocation_result(val)
            if r is not None:
                return r
        elif cls == APPLICATION and num == G_INVOCATION_RESULT:
            # `success` is left out when it is true (an A__mic8 does so)
            success, values = True, []
            for c2, cc2, n2, v2 in ber_parse(val):
                if c2 == CONTEXT and n2 == 1:
                    inner = ber_parse(v2)
                    if inner:
                        success = bool(inner[0][3] and inner[0][3][0])
                elif c2 == CONTEXT and n2 == 2:  # result SEQ OF value
                    for c3, cc3, n3, v3 in ber_parse(v2):        # the SEQUENCE
                        for c4, cc4, n4, v4 in ber_parse(v3):    # each element
                            if c4 == CONTEXT:                    # [0]-wrapped value
                                for c5, cc5, n5, v5 in ber_parse(v4):
                                    values.append(dec_value(n5, v5))
                            else:                                # direct typed value
                                values.append(dec_value(n4, v4))
            return success, values
    return None


def qualified_set_parameter(path: str, value, value_tag: int) -> bytes:
    """Set a QualifiedParameter's value at `path`."""
    # ParameterContents: the value is field [2] ([1] is the description)
    contents = enc_context(2, _enc_tlv(value_tag, _encode_scalar(value, value_tag)))
    qp_inner = bytearray()
    qp_inner += enc_context(0, _enc_tlv(U_RELOID, enc_reloid(path)))
    qp_inner += enc_context(1, _enc_tlv(U_SET | CONSTRUCTED, contents))  # contents [1] SET
    qp = _enc_tlv(APPLICATION | CONSTRUCTED | G_QUALIFIED_PARAMETER, bytes(qp_inner))
    element = _enc_tlv(CONTEXT | CONSTRUCTED | 0, qp)
    return _root(_enc_tlv(APPLICATION | CONSTRUCTED | G_ROOT_ELEMENT_COLLECTION, element))


def _encode_scalar(value, tag: int) -> bytes:
    if tag == U_INT:
        return _enc_int(int(value))
    if tag == U_UTF8:
        return str(value).encode("utf-8")
    if tag == U_BOOL:
        return b"\xff" if value else b"\x00"
    if tag == U_OCTSTR:
        return bytes(value)
    if tag == U_REAL:
        return _enc_real(value)
    raise ValueError(f"unsupported value tag {tag}")


class EmberError(Exception):
    pass


class EmberClient:
    """Blocking Ember+ consumer over TCP."""

    def __init__(self, host: str, port: int = 9000, timeout: float = 3.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock = None
        self.decoder = S101Decoder()

    def connect(self):
        self.sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock.settimeout(self.timeout)

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            finally:
                self.sock = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *a):
        self.close()

    def _send(self, ber_payload: bytes):
        self.sock.sendall(s101_encode(ber_payload))

    def _recv_payloads(self, deadline_reads: int = 40):
        """Read frames until a payload arrives; answer keepalive requests."""
        payloads = []
        for _ in range(deadline_reads):
            try:
                data = self.sock.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            for command, payload in self.decoder.feed(data):
                if command == CMD_KEEPALIVE_REQ:
                    self.sock.sendall(keepalive_response())
                elif command == CMD_PAYLOAD and payload:
                    payloads.append(payload)
            if payloads:
                break
        return payloads

    def get_directory(self, path: str | None = None):
        """Return the child elements at `path` (None = root)."""
        req = root_getdirectory() if not path else qualified_getdirectory(path)
        self._send(req)
        elements = []
        for payload in self._recv_payloads():
            elements += parse_glow_elements(payload, base_path=path)
        # only the children of what was asked for (a device may send more)
        parent = path or ""
        return [e for e in elements if e.path.rpartition(".")[0] == parent]

    def set_parameter(self, path: str, value, value_tag: int = U_INT):
        self._send(qualified_set_parameter(path, value, value_tag))
        self._recv_payloads(deadline_reads=4)  # drain the acknowledgement

    def invoke(self, path: str, args):
        """Invoke an Ember+ function. args: list of (value, universal_tag).
        Returns (success, result_values)."""
        self._send(qualified_invoke(path, args))
        for payload in self._recv_payloads():
            r = parse_invocation_result(payload)
            if r is not None:
                return r
        return (False, [])


# --- Glow tree parsing ----------------------------------------------------

class GlowElement:
    def __init__(self, kind, number, path, identifier=None, description=None,
                 value=None, is_online=None, extra=None):
        self.kind = kind              # 'node' | 'parameter' | 'function'
        self.number = number
        self.path = path              # dotted absolute path
        self.identifier = identifier
        self.description = description
        self.value = value
        self.is_online = is_online
        self.extra = extra or {}      # parameter: minimum, maximum, access, enumeration

    def as_dict(self):
        return dict({"kind": self.kind, "number": self.number, "path": self.path,
                     "identifier": self.identifier, "description": self.description,
                     "value": self.value if not isinstance(self.value, bytes)
                     else self.value.hex()}, **self.extra)


def _join(base, number):
    return str(number) if not base else f"{base}.{number}"


_KINDS = {G_NODE: "node", G_PARAMETER: "parameter", G_FUNCTION: "function",
          G_QUALIFIED_NODE: "node", G_QUALIFIED_PARAMETER: "parameter",
          G_QUALIFIED_FUNCTION: "function"}
_QUALIFIED = (G_QUALIFIED_NODE, G_QUALIFIED_PARAMETER, G_QUALIFIED_FUNCTION)


def parse_glow_elements(payload: bytes, base_path=None):
    """The elements of a Glow message as a flat list of GlowElements. An
    element that only carries children (the answer to a GetDirectory names the
    node asked for and hangs its children below it) is not listed itself."""
    out = []
    _walk(ber_parse(payload), base_path, out)
    return out


def _walk(items, base_path, out):
    for cls, cons, num, val in items:
        if cls == CONTEXT and cons:                       # [0] around an element
            _walk(ber_parse(val), base_path, out)
        elif cls == APPLICATION and num in (G_ROOT, G_ROOT_ELEMENT_COLLECTION,
                                            G_ELEMENT_COLLECTION):
            _walk(ber_parse(val), base_path, out)
        elif cls == APPLICATION and num in _KINDS:
            _parse_element(num, val, base_path, out)


def _parse_element(num, val, base_path, out):
    path = contents = children = None
    for cls, cons, n, v in ber_parse(val):
        if cls != CONTEXT:
            continue
        if n == 0:
            for _, _, _, tv in ber_parse(v):
                path = _oid_to_str(tv) if num in _QUALIFIED else _join(base_path, dec_int(tv))
        elif n == 1:
            contents = v
        elif n == 2:
            children = v
    if path is None:
        return
    if contents is not None or children is None:
        out.append(_build_element(_KINDS[num], int(path.split(".")[-1]), path, contents))
    if children is not None:
        _walk(ber_parse(children), path, out)


def _build_element(kind, number, path, contents):
    identifier = description = value = is_online = None
    extra = {}
    fields = ber_parse(contents) if contents else []
    if len(fields) == 1 and fields[0][0] == UNIVERSAL and fields[0][2] == 17:
        fields = ber_parse(fields[0][3])                  # the contents are a SET
    for cls, cons, n, v in fields:
        if cls != CONTEXT:
            continue
        inner = ber_parse(v)
        if not inner:
            continue
        _, _, tn, tv = inner[0]
        if n == 0:
            identifier = dec_utf8(tv)
        elif n == 1:
            description = dec_utf8(tv)
        elif kind == "node" and n == 3:
            is_online = bool(tv and tv[0])
        elif kind == "parameter":
            if n == 2:
                value = dec_value(tn, tv)
            elif n in (3, 4):
                extra["minimum" if n == 3 else "maximum"] = dec_value(tn, tv)
            elif n == 5:
                extra["access"] = {0: "none", 1: "read", 2: "write",
                                   3: "readWrite"}.get(dec_int(tv), "read")
            elif n == 7:
                extra["enumeration"] = dec_utf8(tv).split("\n")
            elif n in (6, 10):
                extra["format" if n == 6 else "formula"] = dec_utf8(tv)
            elif n in (8, 11):
                extra["factor" if n == 8 else "step"] = dec_value(tn, tv)
    return GlowElement(kind, number, path, identifier, description, value,
                       is_online, extra)
