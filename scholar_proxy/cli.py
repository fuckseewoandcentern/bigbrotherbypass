from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

from . import __version__
from .certs import scholar_ca_fingerprint, scholar_ca_pem, write_runtime_certs
from .config import DEFAULT_DOH, DEFAULT_HTTP_LISTEN, DEFAULT_SOCKS_LISTEN, Settings
from .matcher import load_default_matcher
from .probe import DEFAULT_TEST_HOSTS, format_probe_table, probe_host
from .proxy import ChannelProxy, bound_address, start_servers
from .resolver import Resolver


def _settings_from_args(args: argparse.Namespace) -> Settings:
    extra = []
    if getattr(args, "extra_host", None):
        extra.extend(args.extra_host)
    return Settings(
        doh_endpoint=args.doh,
        mode=args.mode,
        http_listen=args.http,
        socks_listen=args.socks,
        enable_http=not args.no_http,
        enable_socks=not args.no_socks,
        extra_hosts=extra,
        verbose=args.verbose,
    )


def _resolver(settings: Settings) -> Resolver:
    matcher = load_default_matcher(settings.extra_hosts)
    return Resolver(
        matcher,
        endpoint=settings.doh_endpoint,
        mode=settings.mode,
        timeout=settings.doh_timeout,
        cache_ttl=settings.cache_ttl,
        extra_hosts=settings.extra_hosts,
    )


def _print_banner(http_addr: str | None, socks_addr: str | None, settings: Settings) -> None:
    print(f"scholar-proxy {__version__}")
    print(f"DoH      {settings.doh_endpoint}")
    print(f"mode     {settings.mode}")
    if http_addr:
        print(f"HTTP     http://{http_addr}")
    if socks_addr:
        print(f"SOCKS5   socks5://{socks_addr}")
    print("TLS      local CONNECT/SOCKS tunnel only; channel proxy terminates HTTPS")
    print("scope    campus networks with the scholar.edu.cn channel enabled")
    print("stop     Ctrl+C")


async def _serve(settings: Settings) -> None:
    resolver = _resolver(settings)
    logger = (lambda msg: print(msg, flush=True)) if settings.verbose else (lambda _msg: None)
    proxy = ChannelProxy(resolver, connect_timeout=settings.connect_timeout, logger=logger)
    servers = await start_servers(
        proxy,
        http_listen=settings.http_listen if settings.enable_http else None,
        socks_listen=settings.socks_listen if settings.enable_socks else None,
    )
    http_addr = bound_address(servers[0]) if settings.enable_http and servers else None
    socks_index = 1 if settings.enable_http else 0
    socks_addr = bound_address(servers[socks_index]) if settings.enable_socks and len(servers) > socks_index else None
    _print_banner(http_addr, socks_addr, settings)
    try:
        await asyncio.gather(*(server.serve_forever() for server in servers))
    finally:
        for server in servers:
            server.close()
            await server.wait_closed()


def cmd_serve(args: argparse.Namespace) -> int:
    settings = _settings_from_args(args)
    if not settings.enable_http and not settings.enable_socks:
        print("need at least one of HTTP or SOCKS listeners", file=sys.stderr)
        return 2
    try:
        asyncio.run(_serve(settings))
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


def cmd_resolve(args: argparse.Namespace) -> int:
    settings = _settings_from_args(args)
    resolver = _resolver(settings)

    async def run() -> int:
        code = 0
        for host in args.hosts:
            try:
                result = await resolver.resolve(host)
            except Exception as exc:
                print(f"{host}\tERROR\t{exc}")
                code = 1
                continue
            flag = "channel" if result.channel else "direct"
            print(f"{host}\t{flag}\t{result.source}\t{','.join(result.addresses)}")
            if result.error:
                print(f"  note: {result.error}")
        return code

    return asyncio.run(run())


def cmd_test(args: argparse.Namespace) -> int:
    settings = _settings_from_args(args)
    resolver = _resolver(settings)
    hosts = args.hosts or DEFAULT_TEST_HOSTS

    async def run() -> int:
        rows = [await probe_host(resolver, host) for host in hosts]
        print(f"DoH endpoint : {settings.doh_endpoint}")
        print(f"pinned root  : {scholar_ca_fingerprint()}")
        print()
        print(format_probe_table(rows))
        failures = sum(1 for row in rows if not row.get("channel_ok"))
        print()
        if failures:
            print(f"FAILED — {failures}/{len(rows)} did not complete a pinned channel handshake")
            print("If every target fails: this machine is probably not on a campus network with the channel enabled.")
            print("If the pin says mismatch: the channel rotated its certificate; update scholar_proxy/data/scholar-root-ca.pem.")
            return 1
        print(f"OK — {len(rows)}/{len(rows)} reached through the channel and matched the pinned root.")
        return 0

    return asyncio.run(run())


def _detect_shell(requested: str) -> str:
    if requested != "auto":
        return requested
    if os.name == "nt":
        return "powershell"
    return "bash"


def cmd_env(args: argparse.Namespace) -> int:
    paths = write_runtime_certs()
    http = args.http
    shell = _detect_shell(args.shell)
    bundle = str(paths["bundle"])
    if shell == "powershell":
        print(f'$env:HTTP_PROXY="http://{http}"')
        print(f'$env:HTTPS_PROXY="http://{http}"')
        print(f'$env:ALL_PROXY="http://{http}"')
        print(f'$env:NO_PROXY="localhost,127.0.0.1,::1"')
        print(f'$env:SSL_CERT_FILE="{bundle}"')
        print(f'$env:REQUESTS_CA_BUNDLE="{bundle}"')
        print(f'$env:CURL_CA_BUNDLE="{bundle}"')
        print(f'$env:GIT_SSL_CAINFO="{bundle}"')
        print(f'$env:NODE_EXTRA_CA_CERTS="{paths["root"]}"')
    elif shell == "cmd":
        print(f"set HTTP_PROXY=http://{http}")
        print(f"set HTTPS_PROXY=http://{http}")
        print(f"set ALL_PROXY=http://{http}")
        print("set NO_PROXY=localhost,127.0.0.1,::1")
        print(f"set SSL_CERT_FILE={bundle}")
        print(f"set REQUESTS_CA_BUNDLE={bundle}")
        print(f"set CURL_CA_BUNDLE={bundle}")
        print(f"set GIT_SSL_CAINFO={bundle}")
        print(f"set NODE_EXTRA_CA_CERTS={paths['root']}")
    else:
        print(f"export HTTP_PROXY=http://{http}")
        print(f"export HTTPS_PROXY=http://{http}")
        print(f"export ALL_PROXY=http://{http}")
        print("export NO_PROXY=localhost,127.0.0.1,::1")
        print(f"export SSL_CERT_FILE={bundle}")
        print(f"export REQUESTS_CA_BUNDLE={bundle}")
        print(f"export CURL_CA_BUNDLE={bundle}")
        print(f"export GIT_SSL_CAINFO={bundle}")
        print(f"export NODE_EXTRA_CA_CERTS={paths['root']}")
    return 0


def cmd_ca(args: argparse.Namespace) -> int:
    if args.write:
        paths = write_runtime_certs()
        print(paths["root"])
        print(f"bundle {paths['bundle']}")
    else:
        sys.stdout.write(scholar_ca_pem())
        if not scholar_ca_pem().endswith("\n"):
            sys.stdout.write("\n")
    print(f"# fingerprint {scholar_ca_fingerprint()}", file=sys.stderr)
    return 0


def cmd_pac(args: argparse.Namespace) -> int:
    matcher = load_default_matcher(args.extra_host or [])
    patterns = sorted(matcher.exact | matcher.wildcards | matcher.suffixes)
    proxy = f"PROXY {args.http}"
    checks = []
    for name in patterns:
        checks.append(f'    if (dnsDomainIs(host, ".{name}") || host == "{name}") return "{proxy}";')
    body = "\n".join(checks)
    print(
        "function FindProxyForURL(url, host) {\n"
        '  host = host.toLowerCase();\n'
        '  if (isPlainHostName(host) || host == "localhost" || host == "127.0.0.1") return "DIRECT";\n'
        f"{body}\n"
        '  return "DIRECT";\n'
        "}\n"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scholar-proxy",
        description="Cross-platform local proxy for the CERNET scholar.edu.cn academic channel.",
    )
    parser.add_argument("--version", action="version", version=f"scholar-proxy {__version__}")
    sub = parser.add_subparsers(dest="command")

    def add_common(target: argparse.ArgumentParser) -> None:
        target.add_argument("--doh", default=DEFAULT_DOH, help="channel DoH endpoint")
        target.add_argument("--mode", choices=("auto", "always"), default="auto")
        target.add_argument("--http", default=DEFAULT_HTTP_LISTEN, help="HTTP proxy listen address")
        target.add_argument("--socks", default=DEFAULT_SOCKS_LISTEN, help="SOCKS5 listen address")
        target.add_argument("--extra-host", action="append", default=[], help="force a hostname onto the candidate list")
        target.add_argument("-v", "--verbose", action="store_true")

    serve = sub.add_parser("serve", help="start the local HTTP and SOCKS5 proxies")
    add_common(serve)
    serve.add_argument("--no-http", action="store_true")
    serve.add_argument("--no-socks", action="store_true")
    serve.set_defaults(func=cmd_serve)

    resolve = sub.add_parser("resolve", help="resolve hostnames through the channel DoH")
    add_common(resolve)
    resolve.add_argument("hosts", nargs="+")
    resolve.set_defaults(func=cmd_resolve, no_http=True, no_socks=True)

    test = sub.add_parser("test", help="probe DoH, channel routing, and certificate pin")
    add_common(test)
    test.add_argument("hosts", nargs="*")
    test.set_defaults(func=cmd_test, no_http=True, no_socks=True)

    env = sub.add_parser("env", help="print shell exports for proxy and CA bundle")
    env.add_argument("--http", default=DEFAULT_HTTP_LISTEN)
    env.add_argument("--shell", choices=("auto", "bash", "powershell", "cmd"), default="auto")
    env.set_defaults(func=cmd_env)

    ca = sub.add_parser("ca", help="print or write the pinned Scholar Root CA")
    ca.add_argument("--write", action="store_true", help="write PEM files under ~/.scholar-proxy")
    ca.set_defaults(func=cmd_ca)

    pac = sub.add_parser("pac", help="print a PAC script for browsers")
    pac.add_argument("--http", default=DEFAULT_HTTP_LISTEN)
    pac.add_argument("--extra-host", action="append", default=[])
    pac.set_defaults(func=cmd_pac)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args_list = list(sys.argv[1:] if argv is None else argv)
    commands = {"serve", "resolve", "test", "env", "ca", "pac"}
    if not args_list or (args_list[0] not in commands and args_list[0] not in {"-h", "--help", "--version"}):
        args_list = ["serve", *args_list]
    args = parser.parse_args(args_list)
    return int(args.func(args) or 0)
