from __future__ import annotations

import asyncio
import ssl
import time

from .certs import pin_matches, scholar_ca_fingerprint, scholar_ca_pem
from .config import PINNED_FINGERPRINT
from .resolver import Resolver


DEFAULT_TEST_HOSTS = [
    "github.com",
    "huggingface.co",
    "www.google.com",
    "scholar.google.com",
    "en.wikipedia.org",
]


def _scholar_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=scholar_ca_pem())
    return ctx


def _insecure_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


async def _tls_get(address: str, hostname: str, ctx: ssl.SSLContext, timeout: float) -> int | str:
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(address, 443, ssl=ctx, server_hostname=hostname),
        timeout,
    )
    try:
        request = (
            f"GET / HTTP/1.1\r\nHost: {hostname}\r\nUser-Agent: scholar-proxy-probe\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(request)
        await writer.drain()
        header = await asyncio.wait_for(reader.readuntil(b"\r\n"), timeout)
        status_line = header.decode("iso-8859-1", "replace").strip()
        parts = status_line.split(" ")
        if len(parts) > 1 and parts[1].isdigit():
            return int(parts[1])
        return status_line
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def probe_host(resolver: Resolver, hostname: str, timeout: float = 12.0) -> dict:
    started = time.time()
    result = {
        "host": hostname,
        "ok": False,
        "channel": False,
        "ip": None,
        "source": None,
        "pin": None,
        "status": None,
        "error": None,
        "ms": 0,
    }
    try:
        resolution = await resolver.resolve(hostname)
        result["ip"] = resolution.address
        result["source"] = resolution.source
        result["channel"] = resolution.channel
        pin_error = None
        try:
            status = await _tls_get(resolution.address, hostname, _scholar_context(), timeout)
            result["pin"] = "ok"
        except Exception as exc:
            pin_error = exc
            result["pin"] = "mismatch"
            status = await _tls_get(resolution.address, hostname, _insecure_context(), timeout)
        result["status"] = status
        result["ok"] = isinstance(status, int) and 200 <= status < 500
        if pin_error and result["pin"] != "ok":
            result["error"] = f"pin check failed: {type(pin_error).__name__}: {pin_error}"
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    result["ms"] = int((time.time() - started) * 1000)
    result["pinned_root"] = PINNED_FINGERPRINT
    result["local_root"] = scholar_ca_fingerprint()
    result["local_pin_ok"] = pin_matches(scholar_ca_fingerprint())
    result["channel_ok"] = bool(result["ok"] and result["channel"] and result["pin"] == "ok")
    return result


def format_probe_table(rows: list[dict]) -> str:
    lines = [
        f"{'host':<24}{'status':<8}{'ip':<18}{'channel':<9}{'pin':<10}{'src':<8}ms",
        "-" * 86,
    ]
    for row in rows:
        status = str(row["status"] if row.get("status") is not None else "ERR")
        lines.append(
            f"{row['host']:<24}{status:<8}{str(row['ip'] or '-'):<18}"
            f"{('yes' if row['channel'] else 'no'):<9}{str(row['pin'] or '-'):<10}"
            f"{str(row['source'] or '-'):<8}{row['ms']}"
        )
        if row.get("error"):
            lines.append(f"  -> {row['error']}")
    return "\n".join(lines)
