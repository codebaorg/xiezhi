#!/usr/bin/env python3
"""Materialize only digest-locked Git tools and licenses into a runtime stage."""
import argparse
import hashlib
import http.client
import io
import json
from pathlib import Path
import random
import ssl
import stat
import tarfile
import time
import urllib.error
import urllib.request
import zipfile

MAX_BYTES = 160 << 20
RETRYABLE_HTTP = frozenset({429, 502, 503, 504})


def verify(data, digest):
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("digest_mismatch")
    return data


def _retry_delay(exc, attempt):
    if isinstance(exc, urllib.error.HTTPError) and exc.headers:
        ra = exc.headers.get("Retry-After", "").strip()
        if ra.isascii() and ra.isdigit():
            return min(float(ra), 10.0)
    return min(float(2 ** attempt) + random.uniform(0.0, 0.5), 10.0)


def _is_tls_error(exc):
    return (
        isinstance(exc, ssl.SSLError)
        or (isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, ssl.SSLError))
        or "CERTIFICATE_VERIFY_FAILED" in str(exc)
    )


def fetch(url, digest):
    if not url.startswith("https://"):
        raise ValueError("https_required")
    last_err = None
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                data = response.read(MAX_BYTES + 1)
                headers = response.headers
            if len(data) <= MAX_BYTES and headers:
                ce = (headers.get("Content-Encoding") or "").strip().lower()
                cl = (headers.get("Content-Length") or "").strip()
                if ce in ("", "identity") and cl.isascii() and cl.isdigit() and len(data) < int(cl):
                    raise http.client.IncompleteRead(data, int(cl) - len(data))
            break
        except urllib.error.HTTPError as exc:
            last_err = exc
            if exc.code not in RETRYABLE_HTTP or attempt == 2:
                raise
            time.sleep(_retry_delay(exc, attempt))
        except (urllib.error.URLError, TimeoutError, ConnectionResetError, http.client.IncompleteRead) as exc:
            last_err = exc
            if _is_tls_error(exc) or attempt == 2:
                raise
            time.sleep(_retry_delay(exc, attempt))
    else:
        raise last_err
    if len(data) > MAX_BYTES:
        raise ValueError("download_too_large")
    return verify(data, digest)


def binary_from_archive(data, name, binary):
    if name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            items = [entry for entry in archive.infolist() if entry.filename == binary]
            if len(items) != 1:
                raise ValueError("binary_missing_or_duplicate")
            item = items[0]
            mode = item.external_attr >> 16
            if item.is_dir() or stat.S_ISLNK(mode) or item.file_size > MAX_BYTES:
                raise ValueError("binary_not_regular")
            return archive.read(item)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        items = [item for item in archive.getmembers() if item.name == binary]
        if len(items) != 1:
            raise ValueError("binary_missing_or_duplicate")
        item = items[0]
        if not item.isfile() or item.size > MAX_BYTES:
            raise ValueError("binary_not_regular")
        return archive.extractfile(item).read()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os", required=True, choices=("darwin", "linux", "windows"))
    parser.add_argument("--arch", required=True, choices=("arm64", "amd64"))
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    lock = json.loads(Path(__file__).with_name("git-tools-lock.json").read_text())
    tools, sources = {}, {}
    for tool, entry in lock.items():
        name, digest = entry["assets"][args.os + "-" + args.arch]
        data = fetch(entry["release"] + name, digest)
        binary = tool + (".exe" if args.os == "windows" else "")
        if tool == "gitleaks":
            data = binary_from_archive(data, name, binary)
        target = args.out / "tools" / binary
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o755)
        license_data = fetch(entry["license"], entry["license_sha256"])
        license_path = args.out / "licenses" / (tool + ".LICENSE")
        license_path.parent.mkdir(parents=True, exist_ok=True)
        license_path.write_bytes(license_data)
        tools[tool] = {"version": entry["version"], "path": "tools/" + binary,
                       "sha256": hashlib.sha256(data).hexdigest()}
        sources[tool] = {"url": entry["release"] + name, "sha256": digest}
    (args.out / "tool-sources.json").write_text(
        json.dumps({"tools": tools, "sources": sources}, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
