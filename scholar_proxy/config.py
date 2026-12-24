from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


DEFAULT_DOH = "https://doh.scholar.work/dns-query"
DEFAULT_HTTP_LISTEN = "127.0.0.1:18080"
DEFAULT_SOCKS_LISTEN = "127.0.0.1:18081"
CHANNEL_PREFIX = ("205", "164")
PINNED_FINGERPRINT = (
    "4D:A1:57:8B:88:9D:A6:F0:4C:BA:86:F9:0A:34:7E:8F:"
    "D1:56:9C:64:69:FE:2D:64:C0:EF:04:96:31:0B:06:0A"
)


def runtime_dir() -> Path:
    return Path.home() / ".scholar-proxy"


@dataclass
class Settings:
    doh_endpoint: str = DEFAULT_DOH
    mode: str = "auto"  # auto | always
    http_listen: str = DEFAULT_HTTP_LISTEN
    socks_listen: str = DEFAULT_SOCKS_LISTEN
    enable_http: bool = True
    enable_socks: bool = True
    connect_timeout: float = 15.0
    doh_timeout: float = 6.0
    cache_ttl: float = 300.0
    extra_hosts: list[str] = field(default_factory=list)
    verbose: bool = False
