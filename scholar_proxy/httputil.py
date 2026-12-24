from __future__ import annotations

import asyncio
from urllib.parse import urlsplit


HOP_BY_HOP = {
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


def split_host_port(value: str, default_port: int) -> tuple[str, int]:
    text = value.strip()
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        if rest.startswith(":"):
            return host, int(rest[1:] or default_port)
        return host, default_port
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        return host, int(port or default_port)
    return text, default_port


async def read_headers(reader: asyncio.StreamReader, limit: int = 65536) -> tuple[str, dict[str, str], bytes]:
    blob = await reader.readuntil(b"\r\n\r\n")
    if len(blob) > limit:
        raise ValueError("headers too large")
    text = blob.decode("iso-8859-1")
    lines = text.split("\r\n")
    request_line = lines[0]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        if ":" not in line:
            raise ValueError(f"bad header: {line!r}")
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    return request_line, headers, blob


def parse_request_line(line: str) -> tuple[str, str, str]:
    parts = line.split(" ")
    if len(parts) != 3:
        raise ValueError(f"bad request line: {line!r}")
    return parts[0].upper(), parts[1], parts[2]


def origin_target(url: str) -> tuple[str, str, int, str]:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("absolute http URL required")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return parsed.scheme, parsed.hostname, port, path


def filter_headers(headers: dict[str, str]) -> dict[str, str]:
    return {key: value for key, value in headers.items() if key not in HOP_BY_HOP}


async def copy_exact(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, size: int) -> None:
    remaining = size
    while remaining > 0:
        chunk = await reader.read(min(65536, remaining))
        if not chunk:
            raise ConnectionError("unexpected EOF while copying body")
        writer.write(chunk)
        await writer.drain()
        remaining -= len(chunk)


async def copy_chunked(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while True:
        line = await reader.readuntil(b"\r\n")
        writer.write(line)
        size = int(line.split(b";", 1)[0].strip() or b"0", 16)
        if size == 0:
            while True:
                trailer = await reader.readuntil(b"\r\n")
                writer.write(trailer)
                if trailer == b"\r\n":
                    break
            await writer.drain()
            return
        await copy_exact(reader, writer, size)
        writer.write(b"\r\n")
        await reader.readexactly(2)
        await writer.drain()


async def copy_body(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, headers: dict[str, str]) -> None:
    encoding = headers.get("transfer-encoding", "").lower()
    if "chunked" in encoding:
        await copy_chunked(reader, writer)
        return
    if "content-length" in headers:
        await copy_exact(reader, writer, int(headers["content-length"]))


async def splice(reader_a: asyncio.StreamReader, writer_a: asyncio.StreamWriter, reader_b: asyncio.StreamReader, writer_b: asyncio.StreamWriter) -> None:
    async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError, OSError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    await asyncio.gather(pipe(reader_a, writer_b), pipe(reader_b, writer_a), return_exceptions=True)
    for writer in (writer_a, writer_b):
        try:
            await writer.wait_closed()
        except Exception:
            pass
