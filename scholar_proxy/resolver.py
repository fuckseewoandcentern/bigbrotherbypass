from __future__ import annotations

import asyncio
import itertools
import socket
import time
from dataclasses import dataclass

from .doh import DohError, doh_resolve
from .matcher import DomainMatcher, is_channel_address, is_ip, normalize_host


@dataclass
class Resolution:
    hostname: str
    addresses: list[str]
    channel: bool
    source: str
    error: str | None = None

    @property
    def address(self) -> str:
        return self.addresses[0]


class Resolver:
    def __init__(
        self,
        matcher: DomainMatcher,
        *,
        endpoint: str,
        mode: str = "auto",
        timeout: float = 6.0,
        cache_ttl: float = 300.0,
        extra_hosts: list[str] | None = None,
    ) -> None:
        self.matcher = matcher
        self.endpoint = endpoint
        self.mode = mode
        self.timeout = timeout
        self.cache_ttl = cache_ttl
        self.extra_hosts = {normalize_host(h) for h in extra_hosts or []}
        self._cache: dict[str, tuple[float, Resolution]] = {}
        self._doh_ok = True
        self._doh_cooldown_until = 0.0
        self._rr = itertools.count()
        self.stats = {"doh": 0, "system": 0, "channel": 0, "direct": 0, "fail": 0}

    def candidate(self, hostname: str) -> bool:
        host = normalize_host(hostname)
        return host in self.extra_hosts or self.matcher.match(host)

    def _cached(self, hostname: str) -> Resolution | None:
        item = self._cache.get(hostname)
        if not item:
            return None
        expires, resolution = item
        if expires <= time.time():
            self._cache.pop(hostname, None)
            return None
        return resolution

    def _store(self, hostname: str, resolution: Resolution, ttl: float | None = None) -> Resolution:
        lifetime = self.cache_ttl if ttl is None else max(5.0, min(self.cache_ttl, float(ttl)))
        self._cache[hostname] = (time.time() + lifetime, resolution)
        return resolution

    def _pick(self, addresses: list[str]) -> list[str]:
        if len(addresses) <= 1:
            return addresses
        start = next(self._rr) % len(addresses)
        return addresses[start:] + addresses[:start]

    async def _system(self, hostname: str) -> list[str]:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(hostname, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
        addresses: list[str] = []
        for info in infos:
            address = info[4][0]
            if address not in addresses:
                addresses.append(address)
        if not addresses:
            raise OSError(f"system DNS returned no address for {hostname}")
        return addresses

    async def resolve(self, hostname: str) -> Resolution:
        host = normalize_host(hostname.strip("[]"))
        cached = self._cached(host)
        if cached:
            return cached

        if is_ip(host):
            resolution = Resolution(host, [host], is_channel_address(host), "literal")
            return self._store(host, resolution)

        use_doh = self.mode == "always" or self.candidate(host)
        doh_error: str | None = None
        now = time.time()
        if use_doh and self.endpoint and (self._doh_ok or now >= self._doh_cooldown_until):
            try:
                result = await doh_resolve(self.endpoint, host, timeout=self.timeout)
                self._doh_ok = True
                self.stats["doh"] += 1
                addresses = result["addresses"]
                if addresses:
                    channel_addrs = [addr for addr in addresses if is_channel_address(addr)]
                    chosen = self._pick(channel_addrs or addresses)
                    channel = bool(channel_addrs)
                    resolution = Resolution(host, chosen, channel, "doh")
                    self.stats["channel" if channel else "direct"] += 1
                    return self._store(host, resolution, result.get("ttl"))
                doh_error = "DoH returned no A records"
            except DohError as exc:
                doh_error = str(exc)
                if not exc.policy:
                    self._doh_ok = False
                    self._doh_cooldown_until = now + 30.0
            except Exception as exc:
                doh_error = str(exc)
                self._doh_ok = False
                self._doh_cooldown_until = now + 30.0

        try:
            addresses = await self._system(host)
        except Exception as exc:
            self.stats["fail"] += 1
            message = f"system DNS: {exc}"
            if doh_error:
                message = f"DoH: {doh_error}; {message}"
            raise OSError(message) from exc

        self.stats["system"] += 1
        channel_addrs = [addr for addr in addresses if is_channel_address(addr)]
        chosen = self._pick(channel_addrs or addresses)
        channel = bool(channel_addrs)
        self.stats["channel" if channel else "direct"] += 1
        resolution = Resolution(host, chosen, channel, "system", doh_error)
        return self._store(host, resolution)

    def clear(self) -> None:
        self._cache.clear()
