from __future__ import annotations

import asyncio
import ssl
from urllib.parse import urlparse

from .dnsmsg import DnsError, TYPE_A, a_records, build_query, min_ttl, parse_response


class DohError(RuntimeError):
    def __init__(self, message: str, *, policy: bool = False) -> None:
        super().__init__(message)
        self.policy = policy


async def _read_http_message(reader: asyncio.StreamReader, timeout: float) -> tuple[int, dict[str, str], bytes]:
    header_blob = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
    lines = header_blob.decode("iso-8859-1").split("\r\n")
    try:
        _version, status_text, _reason = lines[0].split(" ", 2)
        status = int(status_text)
    except ValueError as exc:
        raise DohError(f"bad DoH status line: {lines[0]!r}") from exc
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = await asyncio.wait_for(_read_chunked(reader), timeout)
    elif "content-length" in headers:
        length = int(headers["content-length"])
        body = await asyncio.wait_for(reader.readexactly(length), timeout)
    else:
        body = await asyncio.wait_for(reader.read(), timeout)
    return status, headers, body


async def _read_chunked(reader: asyncio.StreamReader) -> bytes:
    chunks = bytearray()
    while True:
        line = await reader.readuntil(b"\r\n")
        size = int(line.split(b";", 1)[0].strip(), 16)
        if size == 0:
            await reader.readuntil(b"\r\n")
            break
        chunks.extend(await reader.readexactly(size))
        await reader.readexactly(2)
    return bytes(chunks)


async def doh_resolve(
    endpoint: str,
    hostname: str,
    *,
    timeout: float = 6.0,
    qtype: int = TYPE_A,
) -> dict:
    parsed = urlparse(endpoint)
    if parsed.scheme != "https" or not parsed.hostname:
        raise DohError(f"DoH endpoint must be https://...: {endpoint}")
    port = parsed.port or 443
    path = parsed.path or "/dns-query"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    query = build_query(hostname, qtype=qtype)
    request = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {parsed.hostname}\r\n"
        "Accept: application/dns-message\r\n"
        "Content-Type: application/dns-message\r\n"
        f"Content-Length: {len(query)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii") + query

    sslctx = ssl.create_default_context()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                parsed.hostname,
                port,
                ssl=sslctx,
                server_hostname=parsed.hostname,
            ),
            timeout,
        )
    except Exception as exc:
        raise DohError(f"DoH connect failed: {type(exc).__name__}: {exc}") from exc

    try:
        writer.write(request)
        await writer.drain()
        status, _headers, body = await _read_http_message(reader, timeout)
    except Exception as exc:
        raise DohError(f"DoH request failed: {type(exc).__name__}: {exc}") from exc
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    if status != 200:
        raise DohError(f"DoH HTTP {status}")
    try:
        parsed_dns = parse_response(body)
    except DnsError as exc:
        raise DohError(f"DoH DNS parse failed: {exc}") from exc
    if parsed_dns["rcode"] != 0:
        name = parsed_dns["rcode_name"]
        policy = name in {"FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"}
        raise DohError(f"DoH {name} for {hostname}", policy=policy)
    addresses = a_records(parsed_dns)
    return {
        "addresses": addresses,
        "ttl": min_ttl(parsed_dns),
        "answers": parsed_dns["answers"],
    }
