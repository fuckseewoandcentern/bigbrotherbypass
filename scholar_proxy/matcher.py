from __future__ import annotations

import ipaddress
import re
from importlib.resources import files
from pathlib import Path


HOST_RE = re.compile(
    r"^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,}$"
)


def normalize_host(hostname: str) -> str:
    return hostname.strip().lower().rstrip(".")


def is_ip(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def is_channel_address(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version != 4:
        return False
    packed = ip.packed
    return packed[0] == 205 and packed[1] == 164


class DomainMatcher:
    """Suffix / wildcard matcher for Scholar certificate SAN names."""

    def __init__(self, patterns: list[str] | None = None) -> None:
        self.exact: set[str] = set()
        self.suffixes: set[str] = set()
        self.wildcards: set[str] = set()
        for pattern in patterns or []:
            self.add(pattern)

    def add(self, pattern: str) -> None:
        raw = normalize_host(pattern)
        if not raw or raw.startswith("#"):
            return
        if raw.startswith("*."):
            base = raw[2:]
            if base:
                self.wildcards.add(base)
                self.suffixes.add(base)
            return
        self.exact.add(raw)
        self.suffixes.add(raw)

    def match(self, hostname: str) -> bool:
        host = normalize_host(hostname)
        if not host or is_ip(host):
            return False
        if host in self.exact or host in self.wildcards:
            return True
        labels = host.split(".")
        for i in range(len(labels) - 1):
            suffix = ".".join(labels[i:])
            if suffix in self.suffixes:
                return True
            parent = ".".join(labels[i + 1 :])
            if parent in self.wildcards:
                return True
        return False

    def __len__(self) -> int:
        return len(self.exact) + len(self.wildcards)


def _read_data(name: str) -> str:
    return files("scholar_proxy").joinpath("data", name).read_text(encoding="utf-8")


def load_default_matcher(extra_hosts: list[str] | None = None) -> DomainMatcher:
    matcher = DomainMatcher()
    for blob in (_read_data("domains.txt"), _read_data("extra-suffixes.txt")):
        for line in blob.splitlines():
            item = line.strip()
            if item and not item.startswith("#"):
                matcher.add(item)
    for host in extra_hosts or []:
        matcher.add(host)
    return matcher


def load_matcher_from_file(path: Path, extra_hosts: list[str] | None = None) -> DomainMatcher:
    matcher = DomainMatcher()
    for line in path.read_text(encoding="utf-8").splitlines():
        item = line.strip()
        if item and not item.startswith("#"):
            matcher.add(item)
    for host in extra_hosts or []:
        matcher.add(host)
    return matcher
