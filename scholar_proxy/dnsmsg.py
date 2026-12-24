"""Minimal DNS wire codec for DoH application/dns-message queries."""

from __future__ import annotations

import random
import struct
from typing import Iterable


TYPE_A = 1
TYPE_CNAME = 5
TYPE_AAAA = 28
CLASS_IN = 1

RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


class DnsError(ValueError):
    pass


def encode_name(name: str) -> bytes:
    chunks = bytearray()
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("idna")
        if len(raw) > 63:
            raise DnsError(f"label too long: {label}")
        chunks.append(len(raw))
        chunks.extend(raw)
    chunks.append(0)
    return bytes(chunks)


def build_query(name: str, qtype: int = TYPE_A, qid: int | None = None) -> bytes:
    if qid is None:
        qid = random.randint(1, 0xFFFF)
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    question = encode_name(name) + struct.pack("!HH", qtype, CLASS_IN)
    return header + question


def _read_name(buf: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    cursor = offset
    jumped = False
    end = offset
    guard = 0
    while cursor < len(buf):
        guard += 1
        if guard > 128:
            raise DnsError("DNS name pointer loop")
        length = buf[cursor]
        if length == 0:
            cursor += 1
            if not jumped:
                end = cursor
            break
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(buf):
                raise DnsError("truncated DNS pointer")
            pointer = ((length & 0x3F) << 8) | buf[cursor + 1]
            if not jumped:
                end = cursor + 2
            cursor = pointer
            jumped = True
            continue
        cursor += 1
        if cursor + length > len(buf):
            raise DnsError("truncated DNS label")
        labels.append(buf[cursor : cursor + length].decode("latin1"))
        cursor += length
        if not jumped:
            end = cursor
    return ".".join(labels), end


def parse_response(buf: bytes) -> dict:
    if len(buf) < 12:
        raise DnsError("short DNS response")
    qid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", buf[:12])
    rcode = flags & 0x0F
    offset = 12
    for _ in range(qdcount):
        _name, offset = _read_name(buf, offset)
        offset += 4
        if offset > len(buf):
            raise DnsError("truncated DNS question")
    answers = []
    for _ in range(ancount):
        owner, offset = _read_name(buf, offset)
        if offset + 10 > len(buf):
            raise DnsError("truncated DNS answer header")
        rtype, _rclass, ttl, rdlength = struct.unpack("!HHIH", buf[offset : offset + 10])
        offset += 10
        rdata = buf[offset : offset + rdlength]
        if len(rdata) != rdlength:
            raise DnsError("truncated DNS rdata")
        next_offset = offset + rdlength
        item = {"name": owner, "type": rtype, "ttl": ttl, "data": None}
        if rtype == TYPE_A and rdlength == 4:
            item["data"] = ".".join(str(b) for b in rdata)
            item["kind"] = "A"
        elif rtype == TYPE_AAAA and rdlength == 16:
            groups = [f"{rdata[i] << 8 | rdata[i + 1]:x}" for i in range(0, 16, 2)]
            item["data"] = ":".join(groups)
            item["kind"] = "AAAA"
        elif rtype == TYPE_CNAME:
            cname, _ = _read_name(buf, offset)
            item["data"] = cname
            item["kind"] = "CNAME"
        else:
            item["kind"] = str(rtype)
        answers.append(item)
        offset = next_offset
    return {
        "id": qid,
        "rcode": rcode,
        "rcode_name": RCODE_NAMES.get(rcode, f"rcode {rcode}"),
        "answers": answers,
    }


def a_records(parsed: dict) -> list[str]:
    return [item["data"] for item in parsed["answers"] if item.get("kind") == "A" and item.get("data")]


def min_ttl(parsed: dict, default: int = 60) -> int:
    ttls = [int(item["ttl"]) for item in parsed["answers"] if item.get("ttl")]
    return min(ttls) if ttls else default


def pack_a_response(query: bytes, addresses: Iterable[str], ttl: int = 60) -> bytes:
    """Build a tiny A-record response for tests."""
    if len(query) < 12:
        raise DnsError("short DNS query")
    qid = query[:2]
    offset = 12
    _name, offset = _read_name(query, offset)
    question = query[12:offset + 4]
    answers = bytearray()
    count = 0
    for address in addresses:
        parts = [int(p) for p in address.split(".")]
        if len(parts) != 4:
            raise DnsError(f"not IPv4: {address}")
        answers.extend(b"\xc0\x0c")
        answers.extend(struct.pack("!HHIH", TYPE_A, CLASS_IN, ttl, 4))
        answers.extend(bytes(parts))
        count += 1
    header = qid + struct.pack("!HHHHH", 0x8180, 1, count, 0, 0)
    return header + question + bytes(answers)
