"""Local HTTP CONNECT / SOCKS5 frontends for the Scholar reverse-proxy channel.

The local process never terminates TLS and never mints certificates. HTTPS
clients keep end-to-end TLS with the channel proxy; SNI stays the original
hostname because CONNECT / SOCKS5 only open a TCP tunnel to the address chosen
by the channel DoH resolver.
"""

from __future__ import annotations

import asyncio
import socket
from typing import Callable

from .httputil import (
    copy_body,
    filter_headers,
    origin_target,
    parse_request_line,
    read_headers,
    split_host_port,
    splice,
)
from .resolver import Resolution, Resolver


LogFn = Callable[[str], None]


class ChannelProxy:
    def __init__(
        self,
        resolver: Resolver,
        *,
        connect_timeout: float = 15.0,
        logger: LogFn | None = None,
    ) -> None:
        self.resolver = resolver
        self.connect_timeout = connect_timeout
        self.logger = logger or (lambda _msg: None)
        self.stats = {"connect": 0, "http": 0, "socks": 0, "channel": 0, "direct": 0, "errors": 0}

    def _log(self, message: str) -> None:
        self.logger(message)

    async def open_upstream(self, hostname: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, Resolution]:
        resolution = await self.resolver.resolve(hostname)
        last_error: Exception | None = None
        for address in resolution.addresses:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(address, port),
                    self.connect_timeout,
                )
                if resolution.channel:
                    self.stats["channel"] += 1
                else:
                    self.stats["direct"] += 1
                return reader, writer, resolution
            except Exception as exc:
                last_error = exc
        raise OSError(f"connect {hostname}:{port} failed: {last_error}")

    async def handle_http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        try:
            request_line, headers, _blob = await read_headers(reader)
            method, target, version = parse_request_line(request_line)
        except Exception:
            writer.close()
            await writer.wait_closed()
            return

        if method == "CONNECT":
            await self._handle_connect(reader, writer, target, peer)
            return
        await self._handle_forward(reader, writer, method, target, version, headers, peer)

    async def _handle_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        target: str,
        peer: object,
    ) -> None:
        self.stats["connect"] += 1
        try:
            host, port = split_host_port(target, 443)
            upstream_reader, upstream_writer, resolution = await self.open_upstream(host, port)
        except Exception as exc:
            self.stats["errors"] += 1
            self._log(f"CONNECT {target} failed: {exc}")
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n" + str(exc).encode())
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            return
        tag = "channel" if resolution.channel else "direct"
        self._log(f"CONNECT {tag} {peer} {host}:{port} -> {resolution.address}")
        writer.write(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: scholar-proxy\r\n\r\n")
        await writer.drain()
        await splice(reader, writer, upstream_reader, upstream_writer)

    async def _handle_forward(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        method: str,
        target: str,
        version: str,
        headers: dict[str, str],
        peer: object,
    ) -> None:
        self.stats["http"] += 1
        try:
            scheme, host, port, path = origin_target(target)
            if scheme != "http":
                raise ValueError("HTTPS requests must use CONNECT")
            upstream_reader, upstream_writer, resolution = await self.open_upstream(host, port)
        except Exception as exc:
            self.stats["errors"] += 1
            self._log(f"HTTP {target} failed: {exc}")
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n" + str(exc).encode())
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            return

        tag = "channel" if resolution.channel else "direct"
        self._log(f"HTTP {tag} {peer} {method} {host}{path} -> {resolution.address}")
        out_headers = filter_headers(headers)
        out_headers["host"] = headers.get("host") or host
        out_headers["connection"] = "close"
        header_lines = [f"{method} {path} {version}"]
        for key, value in out_headers.items():
            header_lines.append(f"{key}: {value}")
        upstream_writer.write(("\r\n".join(header_lines) + "\r\n\r\n").encode("iso-8859-1"))
        await upstream_writer.drain()
        try:
            await copy_body(reader, upstream_writer, headers)
            response_line, response_headers, blob = await read_headers(upstream_reader)
            writer.write(blob)
            await writer.drain()
            await copy_body(upstream_reader, writer, response_headers)
            # If the upstream closed without length, copy_body is a no-op; drain the rest.
            if "content-length" not in response_headers and "chunked" not in response_headers.get("transfer-encoding", "").lower():
                if not response_line.startswith("HTTP/1.1 204") and not response_line.startswith("HTTP/1.1 304"):
                    while True:
                        chunk = await upstream_reader.read(65536)
                        if not chunk:
                            break
                        writer.write(chunk)
                        await writer.drain()
        except Exception as exc:
            self.stats["errors"] += 1
            self._log(f"HTTP relay {host} failed: {exc}")
        finally:
            upstream_writer.close()
            writer.close()
            try:
                await upstream_writer.wait_closed()
            except Exception:
                pass
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def handle_socks(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        self.stats["socks"] += 1
        try:
            header = await reader.readexactly(2)
            if header[0] != 5:
                raise ValueError("SOCKS5 required")
            methods = await reader.readexactly(header[1])
            if 0 not in methods:
                writer.write(b"\x05\xff")
                await writer.drain()
                raise ValueError("SOCKS5 no-auth not offered")
            writer.write(b"\x05\x00")
            await writer.drain()
            req = await reader.readexactly(4)
            if req[0] != 5 or req[1] != 1:
                await self._socks_reply(writer, 7)
                raise ValueError("only SOCKS5 CONNECT is supported")
            atyp = req[3]
            if atyp == 1:
                host = socket.inet_ntoa(await reader.readexactly(4))
            elif atyp == 3:
                length = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(length)).decode("idna")
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
            else:
                await self._socks_reply(writer, 8)
                raise ValueError("unsupported SOCKS address type")
            port = int.from_bytes(await reader.readexactly(2), "big")
            upstream_reader, upstream_writer, resolution = await self.open_upstream(host, port)
        except Exception as exc:
            self.stats["errors"] += 1
            self._log(f"SOCKS {peer} failed: {exc}")
            try:
                await self._socks_reply(writer, 1)
            except Exception:
                pass
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return
        tag = "channel" if resolution.channel else "direct"
        self._log(f"SOCKS {tag} {peer} {host}:{port} -> {resolution.address}")
        await self._socks_reply(writer, 0)
        await splice(reader, writer, upstream_reader, upstream_writer)

    async def _socks_reply(self, writer: asyncio.StreamWriter, code: int) -> None:
        writer.write(bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0]))
        await writer.drain()


def parse_listen(value: str) -> tuple[str, int]:
    host, port = split_host_port(value, 0)
    return host, port


async def start_servers(
    proxy: ChannelProxy,
    *,
    http_listen: str | None,
    socks_listen: str | None,
) -> list[asyncio.AbstractServer]:
    servers: list[asyncio.AbstractServer] = []
    if http_listen:
        host, port = parse_listen(http_listen)
        servers.append(await asyncio.start_server(proxy.handle_http, host, port))
    if socks_listen:
        host, port = parse_listen(socks_listen)
        servers.append(await asyncio.start_server(proxy.handle_socks, host, port))
    return servers


def bound_address(server: asyncio.AbstractServer) -> str:
    sockets = server.sockets or []
    if not sockets:
        return "?"
    host, port = sockets[0].getsockname()[:2]
    return f"{host}:{port}"
