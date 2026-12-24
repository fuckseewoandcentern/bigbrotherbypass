from __future__ import annotations

import hashlib
import ssl
from importlib.resources import files
from pathlib import Path

from .config import PINNED_FINGERPRINT, runtime_dir


def scholar_ca_pem() -> str:
    return files("scholar_proxy").joinpath("data", "scholar-root-ca.pem").read_text(encoding="ascii")


def pem_fingerprint(pem: str) -> str:
    der = ssl.PEM_cert_to_DER_cert(pem)
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def scholar_ca_fingerprint() -> str:
    return pem_fingerprint(scholar_ca_pem())


def pin_matches(fingerprint: str) -> bool:
    return fingerprint.replace(":", "").upper() == PINNED_FINGERPRINT.replace(":", "").upper()


def _system_pems() -> list[str]:
    pems: list[str] = []
    if hasattr(ssl, "enum_certificates"):
        for store in ("ROOT", "CA"):
            try:
                entries = ssl.enum_certificates(store)
            except Exception:
                continue
            for cert, encoding, _trust in entries:
                if encoding == "x509_asn":
                    pems.append(ssl.DER_cert_to_PEM_cert(cert))
        if pems:
            return pems
    paths = ssl.get_default_verify_paths()
    candidates = [paths.cafile, paths.openssl_cafile, "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem"]
    seen: set[str] = set()
    for candidate in candidates:
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        path = Path(candidate)
        if path.is_file():
            pems.append(path.read_text(encoding="ascii", errors="ignore"))
            break
    return pems


def build_ca_bundle() -> str:
    parts = _system_pems()
    parts.append(scholar_ca_pem())
    return "\n".join(part.strip() + "\n" for part in parts if part.strip())


def write_runtime_certs() -> dict[str, Path]:
    directory = runtime_dir()
    directory.mkdir(parents=True, exist_ok=True)
    root_path = directory / "scholar-root.pem"
    bundle_path = directory / "ca-bundle.pem"
    root_path.write_text(scholar_ca_pem(), encoding="ascii")
    bundle_path.write_text(build_ca_bundle(), encoding="ascii")
    return {"root": root_path, "bundle": bundle_path}
