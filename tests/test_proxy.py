import asyncio
import unittest

from scholar_proxy.proxy import ChannelProxy, bound_address, start_servers
from scholar_proxy.resolver import Resolution


class FakeResolver:
    def __init__(self, address: str = "127.0.0.1") -> None:
        self.address = address

    async def resolve(self, hostname: str) -> Resolution:
        return Resolution(hostname, [self.address], False, "test")


async def _read_http_response(reader: asyncio.StreamReader) -> tuple[str, bytes]:
    header = await reader.readuntil(b"\r\n\r\n")
    status = header.decode("iso-8859-1").split("\r\n", 1)[0]
    headers = {}
    for line in header.decode("iso-8859-1").split("\r\n")[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    length = int(headers.get("content-length", "0"))
    body = await reader.readexactly(length) if length else b""
    return status, body


class ProxyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.http_hits = 0

        async def handle_origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await reader.readuntil(b"\r\n\r\n")
            body = b"scholar-ok"
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\n"
                + body
            )
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            self.http_hits += 1

        async def handle_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            data = await reader.read(1024)
            writer.write(data)
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        self.origin = await asyncio.start_server(handle_origin, "127.0.0.1", 0)
        self.echo = await asyncio.start_server(handle_echo, "127.0.0.1", 0)
        self.origin_port = self.origin.sockets[0].getsockname()[1]
        self.echo_port = self.echo.sockets[0].getsockname()[1]

        proxy = ChannelProxy(FakeResolver())  # type: ignore[arg-type]
        self.servers = await start_servers(proxy, http_listen="127.0.0.1:0", socks_listen="127.0.0.1:0")
        self.http_addr = bound_address(self.servers[0])
        self.socks_addr = bound_address(self.servers[1])

    async def asyncTearDown(self) -> None:
        for server in [*self.servers, self.origin, self.echo]:
            server.close()
            await server.wait_closed()

    async def test_http_forward(self) -> None:
        host, port = self.http_addr.split(":")
        reader, writer = await asyncio.open_connection(host, int(port))
        request = (
            f"GET http://example.test:{self.origin_port}/hello HTTP/1.1\r\n"
            f"Host: example.test:{self.origin_port}\r\n"
            "Connection: close\r\n\r\n"
        )
        writer.write(request.encode("ascii"))
        await writer.drain()
        status, body = await _read_http_response(reader)
        writer.close()
        await writer.wait_closed()
        self.assertIn("200", status)
        self.assertEqual(body, b"scholar-ok")
        self.assertEqual(self.http_hits, 1)

    async def test_connect_tunnel(self) -> None:
        host, port = self.http_addr.split(":")
        reader, writer = await asyncio.open_connection(host, int(port))
        writer.write(f"CONNECT example.test:{self.echo_port} HTTP/1.1\r\nHost: example.test\r\n\r\n".encode())
        await writer.drain()
        header = await reader.readuntil(b"\r\n\r\n")
        self.assertIn(b"200", header)
        writer.write(b"ping-through-tunnel")
        await writer.drain()
        echoed = await reader.readexactly(len(b"ping-through-tunnel"))
        writer.close()
        await writer.wait_closed()
        self.assertEqual(echoed, b"ping-through-tunnel")

    async def test_socks5_tunnel(self) -> None:
        host, port = self.socks_addr.split(":")
        reader, writer = await asyncio.open_connection(host, int(port))
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        self.assertEqual(await reader.readexactly(2), b"\x05\x00")
        name = b"example.test"
        req = b"\x05\x01\x00\x03" + bytes([len(name)]) + name + self.echo_port.to_bytes(2, "big")
        writer.write(req)
        await writer.drain()
        reply = await reader.readexactly(10)
        self.assertEqual(reply[1], 0)
        writer.write(b"socks-ok")
        await writer.drain()
        echoed = await reader.readexactly(len(b"socks-ok"))
        writer.close()
        await writer.wait_closed()
        self.assertEqual(echoed, b"socks-ok")


if __name__ == "__main__":
    unittest.main()
