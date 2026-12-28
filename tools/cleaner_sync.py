#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import json
import os
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import format_datetime
from contextlib import ExitStack, contextmanager
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from macholib.MachO import MachO
from PIL import Image

from cleaner import health as cleaner_health
from cleaner import install as cleaner_install
from cleaner import network as cleaner_network
from cleaner import patches as cleaner_patches
from cleaner import provenance as cleaner_provenance
from cleaner import schema as cleaner_schema
from cleaner import timing as cleaner_timing
from cleaner import verify as cleaner_verify
from cleaner.errors import SyncError


ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "Assets"
STATE = Path(
    os.environ.get(
        "CLEANER_SYNC_HOME", Path.home() / "Library/Application Support/CleanerSync"
    )
)
SOURCE_APP = Path(os.environ.get("MOLE_SOURCE_APP", "/Applications/Mole.app"))
INSTALLED_APP = Path(
    os.environ.get("CLEANER_INSTALLED_APP", "/Applications/Cleaner.app")
)
BUILD_APP = STATE / "build" / "Cleaner.app"
FEED = STATE / "feed"
SIGNING = STATE / "signing"
LOGS = STATE / "logs"
KEYS = STATE / "keys"
RELEASE = STATE / "release"

APP_NAME = "Cleaner"
BUNDLE_ID = "com.lwh.CleanerX"
BUNDLE_ID_LOWER = "com.lwh.cleanerx"
SHORT_BUNDLE_ID = "com.lwh.clean"
HELPER_ID = "com.lwh.CleanerX.systemhelper"
HELPER_ID_LOWER = "com.lwh.cleanerx.systemhelper"
HELPER_MODULE = "com_lwh_CleanerX_systemhelper"
LOCAL_TEAM = "CLEANERDEV"
CERT_CN = "Cleaner Local Code Signing"
FEED_PORT = 47832
FEED_BASE = f"http://127.0.0.1:{FEED_PORT}"
PATCH_REVISION = int(os.environ.get("CLEANER_PATCH_REVISION", "7"))
GITHUB_REPO = "aaa150010/cleaner"
GITHUB_REPO_URL = f"https://github.com/{GITHUB_REPO}"
PUBLIC_FEED_URL = f"{GITHUB_REPO_URL}/releases/latest/download/appcast.xml"
UPSTREAM_BUNDLE_ID = "com.tw93.MoleApp"
UPSTREAM_TEAM_ID = "5EH69Y5X38"
MINIMUM_SYSTEM_VERSION = "14.0"
DEFAULT_COMMAND_TIMEOUT = 300
CURL_MAX_TIME = "30"
LOCAL_PREVIEW_FEED_URL = f"{FEED_BASE}/preview12.xml"
RELEASE_PREVIEW_PLACEHOLDER = b"http://127.0.0.1:9/"
UPSTREAM_PREVIEW_URL = b"https://mole.fit/appcast-preview.xml"
SPARKLE_NS = "http://www.andymatuschak.org/xml-namespaces/sparkle"

MAIN_PATTERNS = cleaner_patches.legacy_patterns()

MAIN_ID_REPLACEMENTS = [
    (b"com.tw93.MoleApp.systemhelper", b"com.lwh.CleanerX.systemhelper"),
    (b"com.tw93.moleapp.systemhelper", b"com.lwh.cleanerx.systemhelper"),
    (b"com.tw93.MoleApp", b"com.lwh.CleanerX"),
    (b"com.tw93.moleapp", b"com.lwh.cleanerx"),
    (b"com.tw93.Mole", b"com.lwh.clean"),
    (b"com.tw93.mole", b"com.lwh.clean"),
]

MAIN_ENDPOINT_REPLACEMENTS = [
    (b"https://mole.fit/api/checkout", b"http://127.0.0.1:47832/closed"),
    (b"https://mole.fit/purchase", b"http://127.0.0.1:47832/no"),
    (
        b"https://checkout.dodopayments.com/buy/pdt_0NeAQjL4YEqzkukadjRUT",
        b"http://127.0.0.1:47832/" + b"x" * 40,
    ),
]

HELPER_ID_REPLACEMENTS = [
    (b"com.tw93.MoleApp.systemhelper", b"com.lwh.CleanerX.systemhelper"),
    (b"com.tw93.moleapp.systemhelper", b"com.lwh.cleanerx.systemhelper"),
    (b"com_tw93_MoleApp_systemhelper", b"com_lwh_CleanerX_systemhelper"),
    (b"com.tw93.MoleApp", b"com.lwh.CleanerX"),
    (b"com.tw93.moleapp", b"com.lwh.cleanerx"),
    (b"com.tw93.Mole", b"com.lwh.clean"),
    (b"com.tw93.mole", b"com.lwh.clean"),
    (b"5EH69Y5X38", b"CLEANERDEV"),
]

FORBIDDEN_BINARY_STRINGS = [
    b"com.tw93.MoleApp",
    b"com.tw93.moleapp",
    b"https://mole.fit/appcast-preview.xml",
    b"https://mole.fit/api/checkout",
    b"https://mole.fit/purchase",
    b"https://checkout.dodopayments.com/buy/pdt_0NeAQjL4YEqzkukadjRUT",
]


def redact_args(args: list[str]) -> list[str]:
    redacted: list[str] = []
    redact_next = False
    for arg in args:
        if redact_next:
            redacted.append("***")
            redact_next = False
            continue
        if arg in ("-p", "-k", "-P"):
            redacted.append(arg)
            redact_next = True
        elif arg.startswith("pass:"):
            redacted.append("pass:***")
        else:
            redacted.append(arg)
    return redacted


def redact_text(text: str, secrets: tuple[str, ...] = ()) -> str:
    result = text
    for secret in secrets:
        if secret and len(secret) >= 4:
            result = result.replace(secret, "***")
    result = re.sub(r"(pass:)[^\s'\"]+", r"\1***", result)
    return result


def log(message: str) -> None:
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{stamp}] {message}"
    print(line, flush=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    cleaner_health.rotate_log_file(LOGS / "sync.log")
    with (LOGS / "sync.log").open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def run(
    args: list[str],
    *,
    check: bool = True,
    capture: bool = True,
    cwd: Path | None = None,
    input_text: str | None = None,
    timeout: int | float = DEFAULT_COMMAND_TIMEOUT,
    secrets: tuple[str, ...] = (),
    binary: bool = False,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    if env is None and args and args[0] == "gh":
        proxy = network_proxy()
        if proxy:
            env = cleaner_network.proxy_environment(proxy)
    try:
        with cleaner_timing.measure(cleaner_timing.command_phase(args)):
            result = subprocess.run(
                args,
                check=False,
                cwd=cwd,
                text=not binary,
                input=input_text,
                stdout=subprocess.PIPE if capture else None,
                stderr=subprocess.PIPE if capture else None,
                timeout=timeout,
                env=env,
            )
    except subprocess.TimeoutExpired as exc:
        cmd_label = " ".join(redact_args(args))
        raise SyncError(f"{cmd_label} timed out after {timeout}s") from exc
    if check and result.returncode != 0:
        raw_detail = result.stderr or result.stdout or ""
        detail = (
            raw_detail.decode("utf-8", errors="replace")
            if isinstance(raw_detail, bytes)
            else raw_detail
        ).strip()
        detail = redact_text(detail, secrets)
        raise SyncError(
            f"{' '.join(redact_args(args))} failed ({result.returncode}): {detail}"
        )
    return result


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def network_proxy() -> str | None:
    return cleaner_network.detect_proxy()


def git_network_args(args: list[str]) -> list[str]:
    return cleaner_network.git_network_args(args, network_proxy())


def atomic_write_bytes(path: Path, data: bytes, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if mode is None and path.exists():
        mode = path.stat().st_mode & 0o777
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            temp_path.chmod(mode)
        os.replace(temp_path, path)
    except BaseException:
        if temp_path.exists():
            temp_path.unlink()
        raise


def atomic_write_text(path: Path, text: str, mode: int | None = None) -> None:
    atomic_write_bytes(path, text.encode("utf-8"), mode=mode)


def atomic_write_json(path: Path, value: dict, mode: int | None = None) -> None:
    atomic_write_text(
        path,
        json.dumps(value, indent=2, ensure_ascii=False) + "\n",
        mode=mode,
    )


def ensure_dirs() -> None:
    for directory in (STATE, BUILD_APP.parent, FEED, SIGNING, LOGS, KEYS):
        directory.mkdir(parents=True, exist_ok=True)


@contextmanager
def build_lock():
    ensure_dirs()
    with (STATE / "build.lock").open("w") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def read_plist(path: Path) -> dict:
    with path.open("rb") as handle:
        return plistlib.load(handle)


def write_plist(path: Path, value: dict) -> None:
    mode = path.stat().st_mode & 0o777 if path.exists() else None
    atomic_write_bytes(
        path,
        plistlib.dumps(value, fmt=plistlib.FMT_XML, sort_keys=False),
        mode=mode,
    )


def macho_sections(header):
    for _, command, sections in header.commands:
        if not isinstance(sections, list):
            continue
        for section in sections:
            if hasattr(section, "sectname"):
                yield section


def section_file_offset(header, section) -> int:
    return header.offset + section.offset


def section_name(section) -> str:
    return section.sectname.rstrip(b"\0").decode()


FAT_MACHO_MAGICS = {
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
}
MACHO_THIN_MAGICS = {
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
}


def is_macho_file(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    with path.open("rb") as handle:
        magic = handle.read(4)
    return magic in FAT_MACHO_MAGICS or magic in MACHO_THIN_MAGICS


def thin_macho_to_arm64(path: Path) -> bool:
    with path.open("rb") as handle:
        magic = handle.read(4)
    if magic not in FAT_MACHO_MAGICS:
        if magic not in MACHO_THIN_MAGICS:
            return False
        archs = run(["lipo", "-archs", str(path)]).stdout.split()
        if archs != ["arm64"]:
            raise SyncError(
                f"thin Mach-O {path} has unsupported architectures: {archs}"
            )
        return False
    archs = run(["lipo", "-archs", str(path)]).stdout.split()
    if "arm64" not in archs:
        raise SyncError(f"fat Mach-O {path} has no arm64 slice: {archs}")
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.arm64.", dir=str(path.parent))
    os.close(fd)
    temporary = Path(temp_name)
    mode = path.stat().st_mode
    try:
        run(["lipo", str(path), "-thin", "arm64", "-output", str(temporary)])
        temporary.chmod(mode)
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()
    return True


def thin_app_to_arm64(app: Path) -> list[str]:
    thinned = []
    for path in sorted(app.rglob("*")):
        if not is_macho_file(path):
            continue
        try:
            if thin_macho_to_arm64(path):
                thinned.append(str(path.relative_to(app)))
        except SyncError:
            raise
        except Exception as exc:
            raise SyncError(f"failed to thin {path}: {exc}") from exc
    return thinned


def verify_app_architectures(
    app: Path, expected: list[str] | None = None, *, exact: bool = True
) -> dict[str, list[str]]:
    target = ["arm64"] if expected is None else expected
    found: dict[str, list[str]] = {}
    for path in sorted(app.rglob("*")):
        if not is_macho_file(path):
            continue
        archs = run(["lipo", "-archs", str(path)]).stdout.split()
        mismatch = (
            sorted(archs) != sorted(target)
            if exact
            else not set(target).issubset(set(archs))
        )
        if mismatch:
            raise SyncError(
                f"unexpected architectures for {path.relative_to(app)}: {archs}, expected {target}"
            )
        found[str(path.relative_to(app))] = archs
    if "Contents/MacOS/Cleaner" not in found and not (
        app / "Contents/MacOS/Mole"
    ).exists():
        raise SyncError(f"main executable not found in {app}")
    return found


def count_pattern_in_arch(
    data: bytes | bytearray, macho: MachO, arch: str, needle: bytes
) -> int:
    expected_cputype = 0x0100000C if arch == "arm64" else 0x01000007
    matches = 0
    for header in macho.headers:
        if header.header.cputype != expected_cputype:
            continue
        for section in macho_sections(header):
            if section_name(section) != "__text":
                continue
            start = section_file_offset(header, section)
            blob = bytes(data[start : start + section.size])
            cursor = 0
            while True:
                found = blob.find(needle, cursor)
                if found < 0:
                    break
                matches += 1
                cursor = found + 1
    return matches


def verify_patch_anchors(
    executable: Path,
    arches: tuple[str, ...] = ("arm64", "x86_64"),
    patterns: list[dict] | None = None,
) -> list[str]:
    if patterns is None:
        return cleaner_patches.verify_specs(executable, arches=arches)
    data = executable.read_bytes()
    macho = MachO(str(executable))
    available = {
        "arm64": any(h.header.cputype == 0x0100000C for h in macho.headers),
        "x86_64": any(h.header.cputype == 0x01000007 for h in macho.headers),
    }
    source_patterns = patterns
    verified: list[str] = []
    for arch in arches:
        if not available.get(arch, False):
            raise SyncError(f"{executable} is missing required architecture {arch}")
        for pattern in source_patterns:
            if pattern.get("arch", "arm64") != arch:
                continue
            needle = bytes.fromhex(pattern["find"])
            replacement = bytes.fromhex(pattern["replace"])
            if len(needle) != len(replacement):
                raise SyncError(f"pattern replacement length mismatch: {pattern['name']}")
            expected = pattern.get("count", 1)
            found = count_pattern_in_arch(data, macho, arch, needle)
            if found != expected:
                raise SyncError(
                    f"{arch}:{pattern['name']} anchor mismatch: expected {expected}, found {found}"
                )
            verified.append(f"{arch}:{pattern['name']}x{found}")
    return verified


def patch_macho_patterns(path: Path, patterns: list[dict]) -> list[str]:
    original = path.read_bytes()
    data = bytearray(original)
    macho = MachO(str(path))
    applied: list[str] = []
    edits: list[tuple[int, bytes]] = []
    for header in macho.headers:
        arch = (
            "arm64"
            if header.header.cputype == 0x0100000C
            else "x86_64"
            if header.header.cputype == 0x01000007
            else None
        )
        if arch is None:
            continue
        text_sections = [
            section for section in macho_sections(header) if section_name(section) == "__text"
        ]
        for pattern in patterns:
            if pattern.get("arch", "arm64") != arch:
                continue
            needle = bytes.fromhex(pattern["find"])
            replacement = bytes.fromhex(pattern["replace"])
            if len(needle) != len(replacement):
                raise SyncError(f"pattern replacement length mismatch: {pattern['name']}")
            matches: list[int] = []
            for section in text_sections:
                start = section_file_offset(header, section)
                blob = original[start : start + section.size]
                cursor = 0
                while True:
                    found = blob.find(needle, cursor)
                    if found < 0:
                        break
                    matches.append(start + found)
                    cursor = found + 1
            expected = pattern.get("count", 1)
            if len(matches) != expected:
                raise SyncError(
                    f"{pattern['name']}: expected {expected} match(es), found {len(matches)}"
                )
            for offset in matches:
                edits.append((offset, replacement))
            applied.append(f"{arch}:{pattern['name']}x{len(matches)}")
    for offset, replacement in edits:
        data[offset : offset + len(replacement)] = replacement
    atomic_write_bytes(path, bytes(data))
    return applied


def replace_same_length(
    path: Path,
    replacements: list[tuple[bytes, bytes]],
    *,
    required: bool = True,
    min_counts: dict[bytes, int] | None = None,
    forbid_residual: tuple[bytes, ...] = (),
) -> int:
    data = path.read_bytes()
    total = 0
    for old, new in replacements:
        if len(old) != len(new):
            raise SyncError(f"replacement length mismatch: {old!r} -> {new!r}")
        count = data.count(old)
        minimum = (
            min_counts[old]
            if min_counts is not None and old in min_counts
            else (1 if required else 0)
        )
        if count < minimum:
            raise SyncError(f"missing replacement target {old.decode(errors='replace')}")
        data = data.replace(old, new)
        total += count
    for forbidden in forbid_residual:
        residual = data.count(forbidden)
        if residual:
            raise SyncError(
                f"unexpected residual {forbidden.decode(errors='replace')} ({residual} occurrences)"
            )
    atomic_write_bytes(path, data)
    return total


IDENTITY_STATE_FILES = (
    "cert.pem",
    "key.pem",
    "cert.p12",
    "cleaner-local.keychain-db",
    "keychain-password",
)
SPARKLE_KEY_FILES = ("sparkle_ed25519.seed", "sparkle_ed25519.pub")


def _pem_public_der(pem_bytes: bytes, *, is_cert: bool) -> bytes:
    command = (
        ["openssl", "x509", "-pubkey", "-noout"]
        if is_cert
        else ["openssl", "pkey", "-pubout"]
    )
    first = subprocess.run(command, input=pem_bytes, capture_output=True, timeout=30)
    if first.returncode != 0:
        raise SyncError("failed to read public key from certificate or private key")
    second = subprocess.run(
        ["openssl", "pkey", "-pubin", "-outform", "DER"],
        input=first.stdout,
        capture_output=True,
        timeout=30,
    )
    if second.returncode != 0:
        raise SyncError("failed to normalize public key DER")
    return second.stdout


def sparkle_public_from_seed(seed_file: Path) -> bytes:
    try:
        seed = base64.b64decode(seed_file.read_text(encoding="utf-8").strip(), validate=True)
    except Exception as exc:
        raise SyncError(f"invalid Sparkle seed file {seed_file}: {exc}") from exc
    if len(seed) != 32:
        raise SyncError(f"Sparkle seed must be 32 bytes, got {len(seed)}")
    key = Ed25519PrivateKey.from_private_bytes(seed)
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def verify_identity_materials() -> dict:
    signing_files = [SIGNING / name for name in IDENTITY_STATE_FILES]
    sparkle_files = [KEYS / name for name in SPARKLE_KEY_FILES]
    missing = [str(path) for path in (*signing_files, *sparkle_files) if not path.exists()]
    if missing:
        raise SyncError(
            "identity state is incomplete; refusing to regenerate keys. Missing: "
            + ", ".join(missing)
        )
    for private_path in (SIGNING / "key.pem", SIGNING / "cert.p12", SIGNING / "keychain-password", KEYS / "sparkle_ed25519.seed"):
        current_mode = private_path.stat().st_mode & 0o777
        if current_mode & 0o077:
            private_path.chmod(0o600)

    password = (SIGNING / "keychain-password").read_text(encoding="utf-8").strip()
    if not password:
        raise SyncError("keychain-password file is empty")
    keychain = SIGNING / "cleaner-local.keychain-db"
    run(["security", "unlock-keychain", "-p", password, str(keychain)], secrets=(password,))
    find_identity = run(["security", "find-identity", str(keychain)], check=False)
    identity_listing = (find_identity.stdout or "") + (find_identity.stderr or "")

    cert_pem = (SIGNING / "cert.pem").read_bytes()
    key_pem = (SIGNING / "key.pem").read_bytes()
    if _pem_public_der(cert_pem, is_cert=True) != _pem_public_der(key_pem, is_cert=False):
        raise SyncError("certificate and key.pem public keys do not match")

    fingerprint = run(
        ["openssl", "x509", "-in", str(SIGNING / "cert.pem"), "-noout", "-fingerprint", "-sha1"]
    ).stdout.strip()
    if "=" not in fingerprint:
        raise SyncError(f"unexpected openssl fingerprint output: {fingerprint}")
    digest = fingerprint.split("=", 1)[1].replace(":", "").upper()
    if digest not in identity_listing.upper():
        raise SyncError(
            f"signing certificate {digest} not found in keychain {keychain}"
        )

    p12_base = ["openssl", "pkcs12", "-in", str(SIGNING / "cert.p12"), "-nodes", "-passin", f"pass:{password}"]
    p12_check = subprocess.run(p12_base, capture_output=True, timeout=30)
    if p12_check.returncode != 0:
        p12_check = subprocess.run(
            p12_base[:2] + ["-legacy", *p12_base[2:]],
            capture_output=True,
            timeout=30,
        )
    if p12_check.returncode != 0:
        raise SyncError("cert.p12 is unreadable with keychain-password")
    p12_der = subprocess.run(
        ["openssl", "pkey", "-outform", "DER"],
        input=p12_check.stdout,
        capture_output=True,
        timeout=30,
    )
    key_der = subprocess.run(
        ["openssl", "pkey", "-outform", "DER"],
        input=key_pem,
        capture_output=True,
        timeout=30,
    )
    if (
        p12_der.returncode != 0
        or key_der.returncode != 0
        or p12_der.stdout != key_der.stdout
    ):
        raise SyncError("cert.p12 does not contain the expected private key")

    expected_public = sparkle_public_from_seed(KEYS / "sparkle_ed25519.seed")
    try:
        actual_public = base64.b64decode(
            (KEYS / "sparkle_ed25519.pub").read_text(encoding="utf-8").strip(),
            validate=True,
        )
    except Exception as exc:
        raise SyncError(f"invalid Sparkle public key file: {exc}") from exc
    if actual_public != expected_public:
        raise SyncError(
            "Sparkle seed and public key do not match; refusing to overwrite either"
        )

    return {
        "cert": SIGNING / "cert.pem",
        "key": SIGNING / "key.pem",
        "keychain": keychain,
        "password_file": SIGNING / "keychain-password",
        "password": password,
        "root_sha1": digest,
    }


def current_identity() -> dict:
    try:
        return verify_identity_materials()
    except SyncError as exc:
        if "incomplete" in str(exc) or "not found in keychain" in str(exc):
            raise SyncError(f"{exc} (run `setup` only on a brand-new state directory)") from exc
        raise


def setup_identity() -> dict:
    ensure_dirs()
    tracked = [
        SIGNING / name for name in IDENTITY_STATE_FILES
    ] + [KEYS / name for name in SPARKLE_KEY_FILES]
    existing = [path for path in tracked if path.exists()]
    if existing and len(existing) != len(tracked):
        missing = [str(path) for path in tracked if not path.exists()]
        raise SyncError(
            "partial signing/Sparkle state detected; refusing to generate or overwrite keys. "
            "Restore the missing files from your backup first: "
            + ", ".join(missing)
        )
    if existing:
        identity = verify_identity_materials()
        with active_signing_keychain(identity):
            _self_test_codesign(identity)
        return identity

    cert = SIGNING / "cert.pem"
    key = SIGNING / "key.pem"
    keychain = SIGNING / "cleaner-local.keychain-db"
    password_file = SIGNING / "keychain-password"
    if not password_file.exists():
        password_file.write_text(base64.b64encode(os.urandom(24)).decode())
        password_file.chmod(0o600)
    password = password_file.read_text().strip()

    if not (cert.exists() and key.exists()):
        config = SIGNING / "openssl.cnf"
        config.write_text(
            "\n".join(
                [
                    "[ req ]",
                    "distinguished_name = dn",
                    "x509_extensions = v3",
                    "prompt = no",
                    "[ dn ]",
                    f"CN = {CERT_CN}",
                    "O = Cleaner Local",
                    f"OU = {LOCAL_TEAM}",
                    "C = US",
                    "[ v3 ]",
                    "basicConstraints = critical,CA:TRUE",
                    "keyUsage = critical,digitalSignature,keyCertSign",
                    "extendedKeyUsage = critical,codeSigning",
                    "subjectKeyIdentifier = hash",
                    "authorityKeyIdentifier = keyid:always",
                ]
            )
            + "\n"
        )
        run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "3650",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-config",
                str(config),
            ]
        )
        key.chmod(0o600)

    p12 = SIGNING / "cert.p12"
    if not p12.exists():
        p12_export = [
            "openssl",
            "pkcs12",
            "-export",
            "-out",
            str(p12),
            "-inkey",
            str(key),
            "-in",
            str(cert),
            "-name",
            CERT_CN,
            "-passout",
            f"pass:{password}",
        ]
        legacy_export = run(
            p12_export[:3] + ["-legacy", *p12_export[3:]],
            check=False,
            secrets=(password,),
        )
        if legacy_export.returncode != 0:
            run(p12_export, secrets=(password,))

    if not keychain.exists():
        run(["security", "create-keychain", "-p", password, str(keychain)])
        run(["security", "set-keychain-settings", "-lut", "21600", str(keychain)])
        run(["security", "unlock-keychain", "-p", password, str(keychain)])
        run(
            [
                "security",
                "import",
                str(p12),
                "-k",
                str(keychain),
                "-P",
                password,
                "-A",
                "-T",
                "/usr/bin/codesign",
                "-T",
                "/usr/bin/security",
            ],
            secrets=(password,),
        )
        run(
            [
                "security",
                "set-key-partition-list",
                "-S",
                "apple-tool:,apple:,codesign:",
                "-s",
                "-k",
                password,
                str(keychain),
            ],
            secrets=(password,),
        )
    else:
        run(["security", "unlock-keychain", "-p", password, str(keychain)], secrets=(password,))

    seed_file = KEYS / "sparkle_ed25519.seed"
    public_file = KEYS / "sparkle_ed25519.pub"
    if not seed_file.exists():
        seed = os.urandom(32)
        atomic_write_text(
            seed_file, base64.b64encode(seed).decode() + "\n", mode=0o600
        )
        private_key = Ed25519PrivateKey.from_private_bytes(seed)
        public = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        atomic_write_text(
            public_file, base64.b64encode(public).decode() + "\n", mode=0o644
        )

    return verify_identity_materials()


@contextmanager
def active_signing_keychain(identity: dict):
    keychain = identity["keychain"]
    password = identity["password"]
    run(["security", "unlock-keychain", "-p", password, str(keychain)], secrets=(password,))
    run(
        [
            "security",
            "set-key-partition-list",
            "-S",
            "apple-tool:,apple:,codesign:",
            "-s",
            "-k",
            password,
            str(keychain),
        ],
        secrets=(password,),
    )
    yield keychain


def _self_test_codesign(identity: dict) -> None:
    with tempfile.TemporaryDirectory(prefix="cleaner-codesign-test-") as temp_dir:
        target = Path(temp_dir) / "codesign-self-test"
        target.write_bytes(Path("/usr/bin/true").read_bytes())
        target.chmod(0o755)
        sign_single_path(target, identity)


def _codesign_command(path: Path, identity: dict) -> list[str]:
    return [
        "codesign",
        "--force",
        "--sign",
        identity["root_sha1"],
        "--keychain",
        str(identity["keychain"]),
        "--timestamp=none",
        str(path),
    ]


def sign_single_path(path: Path, identity: dict) -> None:
    with active_signing_keychain(identity):
        run(_codesign_command(path, identity), secrets=(identity["password"],))
    run(["codesign", "--verify", "--strict", str(path)])


def sign_bundle(app: Path, identity: dict) -> None:
    with active_signing_keychain(identity):
        framework = app / "Contents/Frameworks/Sparkle.framework"
        versioned = framework / "Versions/B"
        targets = [
            versioned / "XPCServices/Downloader.xpc",
            versioned / "XPCServices/Installer.xpc",
            versioned / "Updater.app",
            versioned / "Autoupdate",
            framework,
        ]
        helper = app / "Contents/Library/LaunchServices" / HELPER_ID
        if helper.exists():
            targets.append(helper)
        for target in targets:
            if target.exists():
                run(_codesign_command(target, identity), secrets=(identity["password"],))
        run(_codesign_command(app, identity), secrets=(identity["password"],))
    run(["codesign", "--verify", "--deep", "--strict", str(app)])


def make_icns(source: Path, output: Path) -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        iconset = Path(temp_dir) / "Cleaner.iconset"
        iconset.mkdir()
        # Transparent margins make macOS place a second rounded tile behind the Dock icon.
        with Image.open(source) as original:
            if original.convert("RGBA").getchannel("A").getextrema()[0] < 255:
                raise SyncError(f"Use an opaque, full-bleed app icon: {source}")
            image = original.convert("RGB")
        sizes = [
            (16, "icon_16x16.png"),
            (32, "icon_16x16@2x.png"),
            (32, "icon_32x32.png"),
            (64, "icon_32x32@2x.png"),
            (128, "icon_128x128.png"),
            (256, "icon_128x128@2x.png"),
            (256, "icon_256x256.png"),
            (512, "icon_256x256@2x.png"),
            (512, "icon_512x512.png"),
            (1024, "icon_512x512@2x.png"),
        ]
        for size, name in sizes:
            image.resize((size, size), Image.Resampling.LANCZOS).save(iconset / name)
        run(["iconutil", "-c", "icns", str(iconset), "-o", str(output)])


def make_moon_runners(resources: Path) -> None:
    source = ASSETS / "MoonRunner.png"
    # The default slot has six frames. Keep the catch and rebound from the ten-frame strip.
    keyframes = (0, 2, 4, 6, 7, 9)
    with Image.open(source) as sheet:
        if sheet.size != (3600, 250) or sheet.mode != "RGBA":
            raise SyncError(f"Expected ten 360×250 RGBA frames in {source}")
        compact = Image.new("RGBA", (178 * len(keyframes), 126))
        for index, frame in enumerate(keyframes):
            left = frame * 360
            image = sheet.crop((left, 0, left + 360, 250))
            image.thumbnail((178, 126), Image.Resampling.LANCZOS)
            compact.paste(image, (index * 178, (126 - image.height) // 2))
        compact.save(resources / "runner-mole.png")
        compact.crop((0, 0, 178, 126)).save(resources / "runner-static.png")
    shutil.copy2(source, resources / "runner-dragon.png")


def make_brand_assets(resources: Path, identity: dict) -> None:
    app_icon = ASSETS / "AppIcon-1024.png"
    icns = resources / "Cleaner.icns"
    make_icns(app_icon, icns)
    shutil.copy2(icns, resources / "mole.icns")

    with Image.open(app_icon) as icon_source:
        logo = icon_source.convert("RGBA").resize((940, 940), Image.Resampling.LANCZOS)
    logo.save(resources / "mole-logo.png")

    make_moon_runners(resources)

    about_name = resources / "drgn.about.png"
    logo.save(about_name)

    brown_base = Image.open(app_icon).convert("RGBA").resize((1024, 1024), Image.Resampling.LANCZOS)
    for brown_name in ("AppIconBrownDark.png", "AppIconBrownLight.png"):
        if (resources / brown_name).exists():
            brown_base.save(resources / brown_name)


def brand_text(value: str) -> str:
    value = value.replace("Mole", "Cleaner")
    value = value.replace("MOLE", "CLEANER")
    value = value.replace("阿鼹", "Cleaner")
    value = value.replace("阿鼴", "Cleaner")
    return value


NEUTRAL_LICENSE_TEXT = {
    "settings.section.updatesLicense": "更新",
    "settings.license.title": "",
    "settings.license.trialDetail": "",
    "settings.license.activeDetail": "",
    "settings.manage": "",
    "license.title": "",
    "license.activate": "",
    "license.activating": "",
    "license.buy": "",
    "license.enterKey": "",
    "license.placeholder": "",
    "license.deviceLimit": "",
    "license.reset": "",
    "license.pill.expired": "",
    "license.pill.issue": "",
    "license.pill.issueHelp": "",
    "license.pill.trial": "",
    "license.proFeature.title": "",
    "license.proFeature.detail": "",
    "license.trialExhausted.title": "",
    "license.trialExhausted.detail": "",
    "license.terms.price": "",
    "license.terms.price.value": "",
    "license.terms.refund": "",
    "license.terms.refund.value": "",
    "license.terms.trial": "",
    "license.terms.trial.value": "",
    "license.terms.updates": "",
    "license.terms.updates.value": "",
    "license.allUnlocked": "All features are unlocked",
    "license.thanksUnlocked": "All features are unlocked",
    "trial.remaining": "",
    "trial.remaining.one": "",
    "onboarding.license.activeTitle": "",
    "onboarding.license.activeSubtitle": "",
    "onboarding.license.trialTitle": "",
    "onboarding.license.trialSubtitle": "",
    "trashRemnant.license.title": "",
    "trashRemnant.license.message": "",
    "trashRemnant.license.activate": "",
}


def neutralize_localized_text(key: str, value: str) -> str:
    if key in NEUTRAL_LICENSE_TEXT:
        return NEUTRAL_LICENSE_TEXT[key]
    if key.startswith("license."):
        if key in ("license.allUnlocked", "license.thanksUnlocked"):
            return "All features are unlocked"
        return ""
    if key.startswith(("onboarding.license.", "trashRemnant.license.")):
        return ""
    return brand_text(value)


def brand_strings_file(path: Path) -> None:
    raw = path.read_bytes()
    if not raw.strip():
        return
    was_utf16_bom = raw.startswith((b"\xff\xfe", b"\xfe\xff"))
    try:
        value = plistlib.loads(raw)
    except Exception:
        value = None
    if not isinstance(value, dict) and was_utf16_bom:
        text_xml = raw.decode("utf-16")
        if "<plist" in text_xml:
            normalized_xml = re.sub(
                r'(<\?xml[^>]*encoding=")[^"]*(")',
                r"\g<1>UTF-8\2",
                text_xml,
                count=1,
            )
            try:
                candidate = plistlib.loads(normalized_xml.encode("utf-8"))
                if isinstance(candidate, dict):
                    value = candidate
            except Exception:
                pass
    if isinstance(value, dict):
        if not value:
            raise SyncError(f"refusing to rewrite empty strings plist: {path}")
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
            raise SyncError(f"non-string entry in strings plist: {path}")
        changed = {
            key: neutralize_localized_text(key, item)
            for key, item in value.items()
        }
        output = plistlib.dumps(changed, fmt=plistlib.FMT_XML, sort_keys=False)
        if was_utf16_bom:
            output = output.decode("utf-8").replace(
                'encoding="UTF-8"', 'encoding="UTF-16"'
            ).encode("utf-16")
        atomic_write_bytes(path, output)
        return

    text: str | None = None
    used_encoding = "utf-8"
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        encodings = ("utf-16",)
    else:
        encodings = ("utf-8-sig", "utf-16")
    for encoding in encodings:
        try:
            text = raw.decode(encoding)
            used_encoding = "utf-16" if encoding == "utf-16" else "utf-8"
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        raise SyncError(f"unable to decode strings file: {path}")
    pattern = re.compile(r'"((?:[^"\\]|\\.)*)"\s*=\s*"((?:[^"\\]|\\.)*)"\s*;')
    pairs = []
    for raw_key, raw_value in pattern.findall(text):
        try:
            key = json.loads(f'"{raw_key}"')
            value = json.loads(f'"{raw_value}"')
        except json.JSONDecodeError as exc:
            raise SyncError(f"invalid string escape in {path}: {exc}") from exc
        pairs.append((key, neutralize_localized_text(key, value)))
    if not pairs:
        raise SyncError(f"no key/value entries matched in non-empty strings file: {path}")
    lines = [
        f"{json.dumps(key, ensure_ascii=False)} = {json.dumps(value, ensure_ascii=False)};"
        for key, value in pairs
    ]
    output_text = "\n".join(lines) + "\n"
    encoded_output = (
        output_text.encode("utf-16")
        if used_encoding == "utf-16"
        else output_text.encode("utf-8")
    )
    atomic_write_bytes(path, encoded_output)


def transform_resource_value(value, key: str | None = None):
    if isinstance(value, dict):
        return {
            transform_resource_value(k, k): transform_resource_value(item, k)
            for k, item in value.items()
        }
    if isinstance(value, list):
        return [transform_resource_value(item, key) for item in value]
    if isinstance(value, str):
        value = value.replace("com.tw93.MoleApp.systemhelper", HELPER_ID)
        value = value.replace("com.tw93.moleapp.systemhelper", HELPER_ID_LOWER)
        value = value.replace("com.tw93.MoleApp", BUNDLE_ID)
        value = value.replace("com.tw93.moleapp", BUNDLE_ID_LOWER)
        value = value.replace("com.tw93.Mole", SHORT_BUNDLE_ID)
        value = value.replace("com.tw93.mole", SHORT_BUNDLE_ID)
        if key in ("names", "strings") and value == "Mole":
            return APP_NAME
        if value == "lit:Mole":
            return f"lit:{APP_NAME}"
        if value == "Mole":
            return APP_NAME
        return value
    return value


def brand_resources(resources: Path) -> None:
    for directory in resources.glob("*.lproj"):
        for name in ("Localizable.strings", "InfoPlist.strings"):
            path = directory / name
            if path.exists():
                brand_strings_file(path)
    releases = resources / "releases"
    if releases.exists():
        for path in releases.glob("*.html"):
            text = path.read_text(encoding="utf-8")
            text = text.replace("Mole", "Cleaner")
            atomic_write_text(path, text)

    for name in ("appfiles.json", "FolderNotes.json"):
        json_path = resources / name
        if not json_path.exists():
            continue
        raw_text = json_path.read_text(encoding="utf-8")
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise SyncError(f"invalid JSON resource {json_path}: {exc}") from exc
        transformed = transform_resource_value(data)
        if " " not in raw_text[:120] and '": ' not in raw_text[:200]:
            serialized = json.dumps(transformed, ensure_ascii=False, separators=(",", ":"))
        else:
            serialized = json.dumps(transformed, ensure_ascii=False, indent=2)
        atomic_write_text(json_path, serialized + ("\n" if raw_text.endswith("\n") else ""))


def rewrite_plist_strings(value, transform):
    if isinstance(value, dict):
        return {
            rewrite_plist_strings(k, transform): rewrite_plist_strings(v, transform)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [rewrite_plist_strings(item, transform) for item in value]
    if isinstance(value, str):
        return transform(value)
    return value


def _replace_bundle_ids(text: str) -> str:
    for old, new in (
        ("com.tw93.MoleApp.systemhelper", HELPER_ID),
        ("com.tw93.moleapp.systemhelper", HELPER_ID_LOWER),
        ("com.tw93.MoleApp", BUNDLE_ID),
        ("com.tw93.moleapp", BUNDLE_ID_LOWER),
        ("com.tw93.Mole", SHORT_BUNDLE_ID),
        ("com.tw93.mole", SHORT_BUNDLE_ID),
    ):
        text = text.replace(old, new)
    return text


def patch_helper(app: Path, identity: dict) -> None:
    launch_services = app / "Contents/Library/LaunchServices"
    old_helper = launch_services / f"{UPSTREAM_BUNDLE_ID}.systemhelper"
    new_helper = launch_services / HELPER_ID
    if new_helper.exists() and old_helper.exists():
        raise SyncError("both upstream and Cleaner helper binaries exist")
    if old_helper.exists():
        old_helper.rename(new_helper)
    if not new_helper.exists():
        raise SyncError("helper binary is missing")

    data = bytearray(new_helper.read_bytes())
    macho = MachO(str(new_helper))
    for header in macho.headers:
        for section in macho_sections(header):
            name = section_name(section)
            if name not in ("__info_plist", "__launchd_plist"):
                continue
            start = section_file_offset(header, section)
            raw = bytes(data[start : start + section.size])
            value = plistlib.loads(raw)
            value = rewrite_plist_strings(value, _replace_bundle_ids)
            if name == "__info_plist":
                value["CFBundleIdentifier"] = HELPER_ID
                value["CFBundleName"] = HELPER_ID
                value["SMAuthorizedClients"] = [
                    f'identifier "{BUNDLE_ID}" and certificate root = H"{identity["root_sha1"].lower()}"'
                ]
            else:
                value["Label"] = HELPER_ID
                value["AssociatedBundleIdentifiers"] = [BUNDLE_ID]
                value["MachServices"] = {HELPER_ID: True}
                value["KeepAlive"] = {
                    "PathState": {
                        f"/private/var/run/{BUNDLE_ID}.awdl-lease": True
                    }
                }
            encoded = plistlib.dumps(value, fmt=plistlib.FMT_XML, sort_keys=False)
            if len(encoded) > section.size:
                raise SyncError(
                    f"{name} grew from {section.size} to {len(encoded)} bytes"
                )
            data[start : start + section.size] = encoded + b" " * (section.size - len(encoded))
    atomic_write_bytes(new_helper, bytes(data))

    replace_same_length(
        new_helper,
        HELPER_ID_REPLACEMENTS,
        required=False,
        forbid_residual=(b"com.tw93.MoleApp", b"com.tw93.moleapp", b"5EH69Y5X38"),
    )


def patch_main_binary(app: Path, *, release: bool = False) -> None:
    executable = app / "Contents/MacOS/Cleaner"
    if not executable.exists():
        source = app / "Contents/MacOS/Mole"
        if not source.exists():
            raise SyncError("main executable is missing")
        source.rename(executable)

    available_arches = cleaner_patches.macho.available_architectures(executable)
    cleaner_patches.apply_specs(executable, arches=available_arches)

    endpoint_min = {old: 1 for old, _ in MAIN_ENDPOINT_REPLACEMENTS}
    replace_same_length(
        executable,
        MAIN_ID_REPLACEMENTS,
        required=False,
        forbid_residual=(b"com.tw93.MoleApp", b"com.tw93.moleapp"),
    )
    replace_same_length(
        executable,
        MAIN_ENDPOINT_REPLACEMENTS,
        min_counts=endpoint_min,
        forbid_residual=tuple(old for old, _ in MAIN_ENDPOINT_REPLACEMENTS),
    )
    replace_same_length(
        executable,
        [
            (
                UPSTREAM_PREVIEW_URL + b"\x00",
                (
                    RELEASE_PREVIEW_PLACEHOLDER.ljust(len(UPSTREAM_PREVIEW_URL), b"\x00")
                    if release
                    else LOCAL_PREVIEW_FEED_URL.encode("ascii")
                )
                + b"\x00",
            )
        ],
        min_counts={UPSTREAM_PREVIEW_URL + b"\x00": 1},
        forbid_residual=(UPSTREAM_PREVIEW_URL,),
    )


def expected_privileged_requirement(root_sha1: str) -> str:
    return f'identifier "{HELPER_ID}" and certificate root = H"{root_sha1.lower()}"'


def expected_client_requirement(root_sha1: str) -> str:
    return f'identifier "{BUNDLE_ID}" and certificate root = H"{root_sha1.lower()}"'


def normalize_cert_hash_requirement(text: str) -> str:
    return re.sub(
        r'(certificate root = H")([0-9A-Fa-f]{40})(")',
        lambda m: m.group(1) + m.group(2).lower() + m.group(3),
        text,
    )


def patch_main_plist(
    app: Path,
    identity: dict,
    upstream: dict,
    *,
    feed_url: str,
    release: bool,
) -> None:
    info_path = app / "Contents/Info.plist"
    info = read_plist(info_path)
    info["CFBundleName"] = APP_NAME
    info["CFBundleDisplayName"] = APP_NAME
    info["CFBundleExecutable"] = APP_NAME
    info["CFBundleIdentifier"] = BUNDLE_ID
    info["CFBundleIconFile"] = APP_NAME
    info.pop("CFBundleIconName", None)
    info["CFBundleShortVersionString"] = upstream["version"]
    info["CFBundleVersion"] = str(upstream["build"] * 1000 + PATCH_REVISION)
    info["CFBundleURLTypes"] = [
        {
            "CFBundleURLName": BUNDLE_ID,
            "CFBundleURLSchemes": ["cleaner"],
        }
    ]
    info["NSHumanReadableCopyright"] = "Copyright © 2026 Cleaner Local."
    info["SMPrivilegedExecutables"] = {
        HELPER_ID: expected_privileged_requirement(identity["root_sha1"])
    }
    info["SUFeedURL"] = feed_url
    info["SUPublicEDKey"] = (KEYS / "sparkle_ed25519.pub").read_text().strip()
    info["SUEnableAutomaticChecks"] = True
    info["SUAllowsAutomaticUpdates"] = False
    info["MoleUpdateChannel"] = "stable"
    info["CleanerUpstreamVersion"] = upstream["version"]
    info["CleanerUpstreamBuild"] = str(upstream["build"])
    info["CleanerPatchRevision"] = str(PATCH_REVISION)
    info["CleanerSourceRevision"] = upstream.get("revision", "")
    info["CleanerBuildProfile"] = "release" if release else "local"
    info["LSMinimumSystemVersion"] = str(
        upstream.get("minimum_system_version", MINIMUM_SYSTEM_VERSION)
    )
    for key in (
        "NSAppleEventsUsageDescription",
        "NSDesktopFolderUsageDescription",
        "NSDocumentsFolderUsageDescription",
        "NSDownloadsFolderUsageDescription",
        "NSSystemAdministrationUsageDescription",
    ):
        if key in info and isinstance(info[key], str):
            info[key] = brand_text(info[key])
    write_plist(info_path, info)


def upstream_metadata(app: Path, *, verify_signature: bool = True) -> dict:
    info = read_plist(app / "Contents/Info.plist")
    if info.get("CFBundleIdentifier") != UPSTREAM_BUNDLE_ID:
        raise SyncError("source app is not the official Mole GUI")
    if verify_signature:
        run(["codesign", "--verify", "--deep", "--strict", str(app)])
    signature = run(["codesign", "-dv", "--verbose=4", str(app)], check=False)
    if signature.returncode != 0:
        raise SyncError(f"unable to read codesign metadata for {app}")
    signature_text = (signature.stderr or "") + (signature.stdout or "")
    fields = {}
    for line in signature_text.splitlines():
        if "=" in line and line.split("=", 1)[0] in (
            "Identifier",
            "TeamIdentifier",
            "Authority",
        ):
            key, value = line.split("=", 1)
            fields.setdefault(key, []).append(value.strip())
    if fields.get("Identifier", [None])[0] != UPSTREAM_BUNDLE_ID:
        raise SyncError("source app codesign Identifier is not com.tw93.MoleApp")
    if fields.get("TeamIdentifier", [None])[0] != UPSTREAM_TEAM_ID:
        raise SyncError("source app signature does not match the installed Mole team")
    if not any(
        authority.startswith("Developer ID Application:")
        for authority in fields.get("Authority", [])
    ):
        raise SyncError("source app signature is not an Apple Developer ID Application signature")
    return {
        "version": str(info["CFBundleShortVersionString"]),
        "build": int(info["CFBundleVersion"]),
        "revision": info.get("MoleSourceRevision", ""),
        "minimum_system_version": str(
            info.get("LSMinimumSystemVersion") or MINIMUM_SYSTEM_VERSION
        ),
    }


def input_fingerprint() -> dict:
    files = [
        ROOT / "tools/cleaner_sync.py",
        *sorted((ROOT / "tools/cleaner").glob("**/*.py")),
        ASSETS / "AppIcon-1024.png",
        ASSETS / "MoonRunner.png",
    ]
    hashes = {str(path.relative_to(ROOT)): sha256_file(path) for path in files}
    payload = {
        "patch_revision": PATCH_REVISION,
        "hashes": hashes,
    }
    digest = sha256_bytes(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    return {"digest": digest, "files": hashes, "patch_revision": PATCH_REVISION}


def stage_app(
    identity: dict,
    upstream: dict,
    *,
    arch: str | None = None,
    feed_url: str = f"{FEED_BASE}/appcast.xml",
    release: bool = False,
    staging_root: Path | None = None,
) -> Path:
    temp_root = staging_root or (STATE / "staging")
    temp_root.mkdir(parents=True, exist_ok=True)
    temp_app = temp_root / "Cleaner.app"
    if temp_app.exists():
        shutil.rmtree(temp_app)
    run(["ditto", str(SOURCE_APP), str(temp_app)])
    snapshot_upstream = upstream_metadata(temp_app)
    if (
        snapshot_upstream["version"] != upstream["version"]
        or snapshot_upstream["build"] != upstream["build"]
    ):
        raise SyncError(
            f"source app changed during staging: {upstream} -> {snapshot_upstream}"
        )
    main_binary = temp_app / "Contents/MacOS/Mole"
    if not main_binary.exists():
        raise SyncError("main executable is missing in staged app")
    verify_patch_anchors(main_binary, ("arm64", "x86_64"))
    if arch == "arm64":
        thin_app_to_arm64(temp_app)
        verify_app_architectures(temp_app, ["arm64"])
        verify_patch_anchors(main_binary, ("arm64",))
    elif arch is not None:
        raise SyncError(f"unsupported release architecture: {arch}")
    patch_main_binary(temp_app, release=release)
    patch_main_plist(
        temp_app,
        identity,
        snapshot_upstream,
        feed_url=feed_url,
        release=release,
    )
    patch_helper(temp_app, identity)
    brand_resources(temp_app / "Contents/Resources")
    make_brand_assets(temp_app / "Contents/Resources", identity)
    sign_bundle(temp_app, identity)
    touch_bundle_mtime(temp_app)
    return temp_app


LSREGISTER_BIN = Path(
    "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister"
)


def touch_bundle_mtime(app: Path) -> None:
    now = time.time()
    os.utime(app, (now, now))
    for icon_name in ("Cleaner.icns", "mole.icns"):
        icon_file = app / "Contents/Resources" / icon_name
        if icon_file.exists():
            os.utime(icon_file, (now, now))


def refresh_launchservices_for_install(app: Path) -> None:
    if not LSREGISTER_BIN.is_file():
        return
    for duplicate in (BUILD_APP, RELEASE / "Cleaner.app"):
        if duplicate.resolve() != app.resolve() and duplicate.exists():
            run([str(LSREGISTER_BIN), "-u", str(duplicate)], check=False)
    touch_bundle_mtime(app)
    run([str(LSREGISTER_BIN), "-f", "-R", "-trusted", str(app)], check=False)


def atomic_replace_dir(source: Path, destination: Path) -> None:
    cleaner_install.atomic_replace_dir(source, destination)


def install_copy(
    source: Path,
    destination: Path,
    *,
    launch: bool = True,
    validate_fn=None,
    expected_build: int | None = None,
    quit_timeout: float = 10.0,
    launch_timeout: float = 10.0,
) -> dict:
    source = Path(source)
    destination = Path(destination)
    source_info_path = source / "Contents/Info.plist"
    source_info = read_plist(source_info_path) if source_info_path.is_file() else {}
    bundle_id = str(source_info.get("CFBundleIdentifier") or BUNDLE_ID)
    if expected_build is None and str(source_info.get("CFBundleVersion", "")).isdigit():
        expected_build = int(source_info["CFBundleVersion"])

    def validate_bundle(path: Path) -> None:
        if validate_fn is not None:
            validate_fn(path)
            return
        run(["codesign", "--verify", "--deep", "--strict", str(path)])

    def refresh(path: Path) -> None:
        if path.resolve() == Path("/Applications/Cleaner.app"):
            refresh_launchservices_for_install(path)

    result = cleaner_install.install_bundle(
        source,
        destination,
        bundle_id=bundle_id,
        journal_path=STATE / "install-state.json",
        expected_build=expected_build,
        launch=launch,
        validate_fn=validate_bundle,
        copy_fn=lambda src, dst: run(["ditto", str(src), str(dst)]),
        run_fn=run,
        launch_fn=lambda path: run(["open", "-a", str(path)]),
        refresh_fn=refresh,
        quit_timeout=quit_timeout,
        launch_timeout=launch_timeout,
    )
    if destination.resolve() == Path("/Applications/Cleaner.app"):
        prime_defaults()
    return result


def prime_defaults() -> None:
    result = run(
        ["defaults", "write", BUNDLE_ID, "onboardingCompleted", "-bool", "YES"],
        check=False,
    )
    if result.returncode != 0:
        log("warning: failed to prime onboardingCompleted default")


def sign_zip(seed_file: Path, archive: Path) -> str:
    with cleaner_timing.measure("zip.sign"):
        seed = base64.b64decode(seed_file.read_text(encoding="utf-8").strip())
        key = Ed25519PrivateKey.from_private_bytes(seed)
        return base64.b64encode(key.sign(archive.read_bytes())).decode()


def verify_archive_signature(
    public_key_b64: str, signature_b64: str, archive: Path
) -> None:
    try:
        public_key = Ed25519PublicKey.from_public_bytes(
            base64.b64decode(public_key_b64, validate=True)
        )
        signature = base64.b64decode(signature_b64, validate=True)
        with cleaner_timing.measure("zip.verify_signature"):
            public_key.verify(signature, archive.read_bytes())
    except InvalidSignature as exc:
        raise SyncError(
            f"Sparkle Ed25519 signature mismatch for {archive.name}"
        ) from exc
    except Exception as exc:
        raise SyncError(f"invalid Sparkle signature metadata: {exc}") from exc


def make_appcast(
    version: str,
    build: int,
    archive_name: str,
    signature: str,
    size: int,
    *,
    feed_url: str = f"{FEED_BASE}/appcast.xml",
    download_url: str | None = None,
    minimum_system_version: str = MINIMUM_SYSTEM_VERSION,
) -> str:
    published = format_datetime(datetime.now(timezone.utc), usegmt=True)
    archive_url = download_url or f"{FEED_BASE}/{archive_name}"
    safe_version = xml_escape(version)
    safe_url = xml_escape(archive_url, {'"': "&quot;"})
    safe_feed_url = xml_escape(feed_url)
    safe_signature = xml_escape(signature)
    return f"""<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <channel>
    <title>Cleaner Updates</title>
    <link>{safe_feed_url}</link>
    <description>Cleaner updates</description>
    <language>zh_CN</language>
    <item>
      <title>Cleaner {safe_version}</title>
      <sparkle:version>{build}</sparkle:version>
      <sparkle:shortVersionString>{safe_version}</sparkle:shortVersionString>
      <sparkle:minimumSystemVersion>{xml_escape(minimum_system_version)}</sparkle:minimumSystemVersion>
      <pubDate>{published}</pubDate>
      <enclosure url="{safe_url}" sparkle:edSignature="{safe_signature}" length="{size}" type="application/octet-stream" />
    </item>
  </channel>
</rss>
"""


def parse_and_verify_appcast(
    xml_bytes: bytes,
    *,
    expected_version: str | None = None,
    expected_build: int | str | None = None,
    expected_url: str | None = None,
    expected_length: int | None = None,
    public_key_b64: str | None = None,
    archive_path: Path | None = None,
) -> dict:
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise SyncError(f"invalid appcast XML: {exc}") from exc
    build_text = root.findtext(f".//{{{SPARKLE_NS}}}version")
    short_version = root.findtext(f".//{{{SPARKLE_NS}}}shortVersionString")
    enclosure = root.find(".//enclosure")
    if build_text is None or not build_text.isdigit():
        raise SyncError(f"appcast missing valid sparkle:version: {build_text!r}")
    if short_version is None:
        raise SyncError("appcast missing sparkle:shortVersionString")
    if enclosure is None:
        raise SyncError("appcast missing enclosure")
    url = enclosure.attrib.get("url", "")
    length_text = enclosure.attrib.get("length", "")
    signature_b64 = enclosure.attrib.get(
        f"{{{SPARKLE_NS}}}edSignature", ""
    )
    if not url or not length_text.isdigit() or not signature_b64:
        raise SyncError("appcast enclosure missing url, length or edSignature")
    if expected_version is not None and short_version != expected_version:
        raise SyncError(
            f"appcast short version {short_version} != expected {expected_version}"
        )
    if expected_build is not None and build_text != str(expected_build):
        raise SyncError(
            f"appcast build {build_text} != expected {expected_build}"
        )
    if expected_url is not None and url != expected_url:
        raise SyncError(f"appcast URL {url} != expected {expected_url}")
    if expected_length is not None and int(length_text) != expected_length:
        raise SyncError(
            f"appcast length {length_text} != expected {expected_length}"
        )
    if archive_path is not None:
        if int(length_text) != archive_path.stat().st_size:
            raise SyncError(
                f"appcast length {length_text} != archive size {archive_path.stat().st_size}"
            )
        if public_key_b64 is None:
            raise SyncError("public_key_b64 is required when verifying archive_path")
        verify_archive_signature(public_key_b64, signature_b64, archive_path)
    return {
        "build": int(build_text),
        "version": short_version,
        "url": url,
        "length": int(length_text),
        "signature": signature_b64,
    }


def helper_plists_from_binary(helper_path: Path) -> dict[str, dict]:
    data = helper_path.read_bytes()
    macho = MachO(str(helper_path))
    found: dict[str, dict] = {}
    for header in macho.headers:
        for section in macho_sections(header):
            name = section_name(section)
            if name in ("__info_plist", "__launchd_plist") and name not in found:
                start = section_file_offset(header, section)
                found[name] = plistlib.loads(data[start : start + section.size])
    if set(found) != {"__info_plist", "__launchd_plist"}:
        raise SyncError(f"helper is missing embedded plist sections: {sorted(found)}")
    return found


def verify_app_bundle(
    app: Path,
    *,
    profile: str,
    identity: dict,
    upstream: dict | None = None,
    expected_build: int | None = None,
    strict_preview: bool = True,
    strict_resources: bool = True,
    require_exact_arm64: bool = True,
) -> dict:
    if not app.is_dir():
        raise SyncError(f"app bundle missing: {app}")
    run(["codesign", "--verify", "--deep", "--strict", str(app)])
    cleaner_verify.verify_nested_signatures(
        app, identity["root_sha1"], run_fn=run
    )
    verify_app_architectures(app, ["arm64"], exact=require_exact_arm64)

    info = read_plist(app / "Contents/Info.plist")
    if info.get("CFBundleIdentifier") != BUNDLE_ID:
        raise SyncError(f"wrong CFBundleIdentifier: {info.get('CFBundleIdentifier')}")
    if info.get("CFBundleName") != APP_NAME or info.get("CFBundleExecutable") != APP_NAME:
        raise SyncError("CFBundleName or CFBundleExecutable is not Cleaner")
    upstream_version = str(info.get("CleanerUpstreamVersion", ""))
    upstream_build_text = str(info.get("CleanerUpstreamBuild", ""))
    patch_revision_text = str(info.get("CleanerPatchRevision", ""))
    if not upstream_version or not upstream_build_text.isdigit() or not patch_revision_text.isdigit():
        raise SyncError("missing Cleaner upstream/patch metadata in Info.plist")
    computed_build = int(upstream_build_text) * 1000 + int(patch_revision_text)
    if str(info.get("CFBundleVersion")) != str(computed_build):
        raise SyncError(
            f"CFBundleVersion {info.get('CFBundleVersion')} != {computed_build}"
        )
    if info.get("CFBundleShortVersionString") != upstream_version:
        raise SyncError("CFBundleShortVersionString differs from CleanerUpstreamVersion")
    if upstream is not None:
        if upstream_version != upstream["version"] or int(upstream_build_text) != upstream["build"]:
            raise SyncError(
                f"app upstream version ({upstream_version}, {upstream_build_text}) != {upstream}"
            )
        if int(patch_revision_text) != PATCH_REVISION:
            raise SyncError(
                f"app patch revision {patch_revision_text} != {PATCH_REVISION}"
            )
        expected_minimum = upstream.get("minimum_system_version")
        if (
            expected_minimum is not None
            and str(info.get("LSMinimumSystemVersion")) != str(expected_minimum)
        ):
            raise SyncError(
                f"app minimum system version {info.get('LSMinimumSystemVersion')} "
                f"!= upstream {expected_minimum}"
            )
    if expected_build is not None and computed_build != expected_build:
        raise SyncError(f"computed build {computed_build} != expected {expected_build}")

    expected_feed = PUBLIC_FEED_URL if profile == "release" else f"{FEED_BASE}/appcast.xml"
    if info.get("SUFeedURL") != expected_feed:
        raise SyncError(f"SUFeedURL {info.get('SUFeedURL')} != {expected_feed}")
    if info.get("CleanerBuildProfile") != profile:
        raise SyncError(
            f"CleanerBuildProfile {info.get('CleanerBuildProfile')} != {profile}"
        )
    if info.get("MoleUpdateChannel") != "stable":
        raise SyncError(f"unexpected update channel: {info.get('MoleUpdateChannel')}")
    expected_pubkey = (KEYS / "sparkle_ed25519.pub").read_text(encoding="utf-8").strip()
    if info.get("SUPublicEDKey") != expected_pubkey:
        raise SyncError("Info.plist SUPublicEDKey does not match local Sparkle public key")
    requirement = expected_privileged_requirement(identity["root_sha1"])
    actual_privileged = info.get("SMPrivilegedExecutables") or {}
    if (
        set(actual_privileged) != {HELPER_ID}
        or normalize_cert_hash_requirement(str(actual_privileged.get(HELPER_ID, "")))
        != requirement
    ):
        raise SyncError("SMPrivilegedExecutables does not match Cleaner helper requirement")
    url_types = info.get("CFBundleURLTypes") or []
    schemes = [
        scheme
        for entry in url_types
        if isinstance(entry, dict)
        for scheme in entry.get("CFBundleURLSchemes", [])
    ]
    if "cleaner" not in schemes:
        raise SyncError("cleaner URL scheme missing from Info.plist")

    helper = app / "Contents/Library/LaunchServices" / HELPER_ID
    if not helper.is_file():
        raise SyncError(f"renamed helper missing: {helper}")
    old_helper = app / "Contents/Library/LaunchServices" / f"{UPSTREAM_BUNDLE_ID}.systemhelper"
    if old_helper.exists():
        raise SyncError("upstream helper still present alongside renamed helper")
    helper_requirement = run(["codesign", "-d", "-r-", str(helper)], check=False)
    helper_req_text = (helper_requirement.stdout or "") + (helper_requirement.stderr or "")
    if f'identifier "{HELPER_ID}" and certificate root = H"{identity["root_sha1"].lower()}"' not in helper_req_text:
        raise SyncError(f"helper designated requirement mismatch: {helper_req_text.strip()}")
    embedded = helper_plists_from_binary(helper)
    info_plist = embedded["__info_plist"]
    launchd_plist = embedded["__launchd_plist"]
    if info_plist.get("CFBundleIdentifier") != HELPER_ID:
        raise SyncError("helper __info_plist CFBundleIdentifier mismatch")
    client_requirement = expected_client_requirement(identity["root_sha1"])
    if [normalize_cert_hash_requirement(str(item)) for item in info_plist.get("SMAuthorizedClients", [])] != [client_requirement]:
        raise SyncError("helper SMAuthorizedClients mismatch")
    if launchd_plist.get("Label") != HELPER_ID:
        raise SyncError("helper __launchd_plist Label mismatch")
    if launchd_plist.get("AssociatedBundleIdentifiers") != [BUNDLE_ID]:
        raise SyncError("helper AssociatedBundleIdentifiers mismatch")
    if launchd_plist.get("MachServices") != {HELPER_ID: True}:
        raise SyncError("helper MachServices mismatch")

    main_binary_path = app / "Contents/MacOS/Cleaner"
    if not main_binary_path.is_file():
        raise SyncError("main executable Contents/MacOS/Cleaner missing")
    main_mode = main_binary_path.stat().st_mode & 0o777
    if not (main_mode & 0o111) or main_mode != 0o755:
        raise SyncError(
            f"main executable has invalid permissions {oct(main_mode)}, expected 0o755"
        )
    helper_mode = helper.stat().st_mode & 0o777
    if not (helper_mode & 0o111):
        raise SyncError(
            f"helper binary is not executable (mode {oct(helper_mode)})"
        )
    main_binary = main_binary_path.read_bytes()
    for forbidden in FORBIDDEN_BINARY_STRINGS:
        if forbidden in main_binary:
            raise SyncError(
                f"forbidden string remains in main binary: {forbidden.decode()}"
            )
    helper_bytes = helper.read_bytes()
    for forbidden in (b"com.tw93.MoleApp", b"com.tw93.moleapp", b"5EH69Y5X38"):
        if forbidden in helper_bytes:
            raise SyncError(f"forbidden string remains in helper: {forbidden.decode()}")

    available_arches = cleaner_patches.macho.available_architectures(main_binary_path)
    cleaner_patches.verify_residual(main_binary_path, arches=available_arches)

    preview_cstr = (
        RELEASE_PREVIEW_PLACEHOLDER.ljust(len(UPSTREAM_PREVIEW_URL), b"\x00")
        if profile == "release"
        else LOCAL_PREVIEW_FEED_URL.encode("ascii")
    ) + b"\x00"
    if preview_cstr not in main_binary:
        if strict_preview:
            raise SyncError(f"expected preview feed string missing for {profile} profile")
        legacy_preview = LOCAL_PREVIEW_FEED_URL.encode("ascii") + b"\x00"
        if legacy_preview not in main_binary:
            raise SyncError("preview feed string missing from main binary")

    resources = app / "Contents/Resources"
    icon = resources / "Cleaner.icns"
    if not icon.is_file():
        raise SyncError("Cleaner.icns missing")
    expected_icon_hash = sha256_bytes(
        Image.open(ASSETS / "AppIcon-1024.png").convert("RGBA").tobytes()
    )
    with Image.open(icon) as image:
        image_rgba = image.convert("RGBA")
        if image_rgba.getchannel("A").getextrema()[0] != 255:
            raise SyncError("Cleaner.icns has transparent padding")
        if sha256_bytes(image_rgba.tobytes()) != expected_icon_hash:
            raise SyncError("Cleaner.icns pixels do not match AppIcon-1024.png")
    for brown_name in ("AppIconBrownDark.png", "AppIconBrownLight.png"):
        brown_file = resources / brown_name
        if brown_file.exists():
            with Image.open(brown_file) as brown_image:
                if sha256_bytes(brown_image.convert("RGBA").tobytes()) != sha256_bytes(
                    Image.open(ASSETS / "AppIcon-1024.png").convert("RGBA").tobytes()
                ):
                    raise SyncError(f"{brown_name} was not replaced with the Cleaner icon")
    compact = Image.open(resources / "runner-mole.png")
    if compact.size != (178 * 6, 126):
        raise SyncError(f"unexpected runner-mole.png size: {compact.size}")
    compact.close()

    for json_name in ("appfiles.json", "FolderNotes.json"):
        json_file = resources / json_name
        if json_file.exists():
            raw = json_file.read_bytes()
            json.loads(raw)
            if strict_resources and (b"com.tw93.MoleApp" in raw or b"com.tw93.moleapp" in raw):
                raise SyncError(f"{json_name} still references upstream Mole bundle ID")

    for lproj in resources.glob("*.lproj"):
        localizable = lproj / "Localizable.strings"
        if not localizable.exists():
            continue
        raw_strings = localizable.read_bytes()
        if len(raw_strings) < 20:
            raise SyncError(f"Localizable.strings looks empty: {localizable}")

    return {
        "version": upstream_version,
        "build": computed_build,
        "upstream_build": int(upstream_build_text),
        "patch_revision": int(patch_revision_text),
        "profile": profile,
        "arch": "arm64" if require_exact_arm64 else "universal-with-arm64",
        "minimum_system_version": str(
            info.get("LSMinimumSystemVersion") or MINIMUM_SYSTEM_VERSION
        ),
    }


def verify_zip_matches_app(zip_path: Path, reference_app: Path) -> dict:
    run(["codesign", "--verify", "--strict", str(zip_path)], check=False)
    with tempfile.TemporaryDirectory(prefix="cleaner-zip-verify-") as temp_dir:
        extract_dir = Path(temp_dir)
        run(["ditto", "-x", "-k", str(zip_path), str(extract_dir)])
        extracted_apps = list(extract_dir.glob("*.app"))
        if len(extracted_apps) != 1 or extracted_apps[0].name != APP_NAME + ".app":
            raise SyncError(f"ZIP must contain a single Cleaner.app, found {extracted_apps}")
        extracted = extracted_apps[0]
        run(["codesign", "--verify", "--deep", "--strict", str(extracted)])
        ref_exe = (reference_app / "Contents/MacOS/Cleaner").read_bytes()
        ext_exe = (extracted / "Contents/MacOS/Cleaner").read_bytes()
        if ref_exe != ext_exe:
            raise SyncError("ZIP main executable differs from reference app")
        ref_plist = (reference_app / "Contents/Info.plist").read_bytes()
        ext_plist = (extracted / "Contents/Info.plist").read_bytes()
        if ref_plist != ext_plist:
            raise SyncError("ZIP Info.plist differs from reference app")
        ref_helper = reference_app / "Contents/Library/LaunchServices" / HELPER_ID
        ext_helper = extracted / "Contents/Library/LaunchServices" / HELPER_ID
        if ref_helper.read_bytes() != ext_helper.read_bytes():
            raise SyncError("ZIP helper binary differs from reference app")
    return {"zip_sha256": sha256_file(zip_path), "zip_size": zip_path.stat().st_size}


@contextmanager
def _mount_readonly_dmg(dmg_path: Path, *, prefix: str):
    with tempfile.TemporaryDirectory(prefix=prefix) as temp_dir:
        mount_point = Path(temp_dir) / "mnt"
        mount_point.mkdir()
        run(
            [
                "hdiutil",
                "attach",
                "-nobrowse",
                "-readonly",
                "-noverify",
                "-mountpoint",
                str(mount_point),
                str(dmg_path),
            ]
        )
        try:
            apps = list(mount_point.glob("*.app"))
            if [p.name for p in apps] != ["Cleaner.app"]:
                raise SyncError(f"DMG must contain Cleaner.app, found {apps}")
            yield apps[0]
        finally:
            run(["hdiutil", "detach", str(mount_point)], check=False)


@contextmanager
def _verified_dmg(dmg_path: Path, reference_app: Path, identity: dict):
    run(["codesign", "--verify", "--strict", str(dmg_path)])
    run(["hdiutil", "verify", str(dmg_path)], timeout=600)
    with _mount_readonly_dmg(dmg_path, prefix="cleaner-dmg-verify-") as mounted_app:
        apps_link = mounted_app.parent / "Applications"
        if not apps_link.is_symlink() or str(apps_link.readlink()) != "/Applications":
            raise SyncError("DMG Applications symlink missing or invalid")
        instructions = mounted_app.parent / "使用说明.txt"
        if not instructions.is_file() or not instructions.read_text(encoding="utf-8").strip():
            raise SyncError("DMG 使用说明.txt missing or empty")
        verify_app_bundle(mounted_app, profile="release", identity=identity)
        comparisons = {
            "main binary": Path("Contents/MacOS/Cleaner"),
            "Info.plist": Path("Contents/Info.plist"),
            "helper binary": Path("Contents/Library/LaunchServices") / HELPER_ID,
        }
        for label, path in comparisons.items():
            if (mounted_app / path).read_bytes() != (reference_app / path).read_bytes():
                raise SyncError(f"DMG app {label} differs from release app")
        verified_state = _artifact_file_state(dmg_path)
        dmg_info = {"dmg_sha256": sha256_file(dmg_path), "dmg_size": verified_state[0]}
        yield dmg_info, mounted_app, verified_state


def verify_dmg_contents(dmg_path: Path, reference_app: Path, identity: dict) -> dict:
    with _verified_dmg(dmg_path, reference_app, identity) as (dmg_info, _, _):
        return dmg_info


def _artifact_file_state(path: Path) -> tuple[int, int, int, int, int]:
    info = path.stat()
    return info.st_size, info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns


def verify_release_directory(
    release_dir: Path,
    identity: dict | None = None,
    *,
    require_current_fingerprint: bool = False,
    _retained_dmg_mount: ExitStack | None = None,
) -> dict:
    identity = identity or current_identity()
    release_dir = Path(release_dir)
    app = release_dir / "Cleaner.app"
    app_meta = verify_app_bundle(app, profile="release", identity=identity)
    artifacts = release_dir / "artifacts"
    tag = f"v{app_meta['version']}-cleaner.{app_meta['patch_revision']}"
    zip_name = f"Cleaner-{app_meta['version']}-{app_meta['build']}-arm64.zip"
    dmg_name = f"Cleaner-{app_meta['version']}-{app_meta['build']}-arm64.dmg"
    zip_path = artifacts / zip_name
    dmg_path = artifacts / dmg_name
    appcast_path = artifacts / "appcast.xml"
    manifest_path = release_dir / "manifest.json"
    for path in (zip_path, dmg_path, appcast_path, manifest_path):
        if not path.is_file():
            raise SyncError(f"release artifact missing: {path}")

    manifest = cleaner_schema.load_json(manifest_path)
    if manifest.get("tag") != tag:
        raise SyncError(f"manifest tag {manifest.get('tag')} != {tag}")
    if manifest.get("build") != app_meta["build"]:
        raise SyncError(f"manifest build {manifest.get('build')} != {app_meta['build']}")
    if manifest.get("version") not in (None, app_meta["version"]):
        raise SyncError(f"manifest version {manifest.get('version')} != {app_meta['version']}")
    if (
        require_current_fingerprint
        and manifest.get("input_fingerprint") != input_fingerprint()["digest"]
    ):
        raise SyncError("release manifest input fingerprint differs from current script/assets")

    manifest_artifacts = manifest.get("artifacts") or {}
    artifact_states = {}
    for path in (zip_path, dmg_path, appcast_path):
        rel_path = path.relative_to(release_dir).as_posix()
        entry = manifest_artifacts.get(rel_path)
        if not isinstance(entry, dict):
            raise SyncError(f"manifest missing entry for {rel_path}")
        state = _artifact_file_state(path)
        size, *_ = state
        if entry.get("size") != size:
            raise SyncError(f"manifest hash/size mismatch for {rel_path}")
        artifact_states[path] = state

    if not cleaner_schema.is_legacy(manifest):
        if manifest.get("source_dirty") is not False:
            raise SyncError("release manifest was not built from a clean source tree")
        if not manifest.get("git_head_at_build") or not manifest.get("git_tree_at_build"):
            raise SyncError("release manifest is missing git commit/tree provenance")
        expected_minimum = manifest.get("minimum_system_version")
        if expected_minimum != app_meta.get("minimum_system_version"):
            raise SyncError(
                f"manifest minimum system version {expected_minimum} "
                f"!= app {app_meta.get('minimum_system_version')}"
            )
        app_tree = cleaner_verify.tree_digest(app)
        if manifest.get("app_tree", {}).get("sha256") != app_tree["sha256"]:
            raise SyncError("manifest app tree hash mismatch")
        files = manifest.get("files") or {}
        file_checks = {
            "main_binary_sha256": app / "Contents/MacOS/Cleaner",
            "helper_sha256": app / "Contents/Library/LaunchServices" / HELPER_ID,
            "info_plist_sha256": app / "Contents/Info.plist",
        }
        for key, path in file_checks.items():
            if files.get(key) != sha256_file(path):
                raise SyncError(f"manifest {key} mismatch")
    elif manifest.get("app_tree"):
        app_tree = cleaner_verify.tree_digest(app)
        if manifest["app_tree"].get("sha256") != app_tree["sha256"]:
            raise SyncError("manifest app tree hash mismatch")

    zip_info = verify_zip_matches_app(zip_path, app)
    appcast = appcast_path.read_bytes()
    expected_url = f"{GITHUB_REPO_URL}/releases/download/{tag}/{zip_name}"
    parse_and_verify_appcast(
        appcast,
        expected_version=app_meta["version"],
        expected_build=app_meta["build"],
        expected_url=expected_url,
        expected_length=zip_info["zip_size"],
        public_key_b64=(KEYS / "sparkle_ed25519.pub").read_text().strip(),
        archive_path=zip_path,
    )
    with ExitStack() as local_mounts:
        mount_owner = _retained_dmg_mount or local_mounts
        dmg_info, mounted_app, dmg_state = mount_owner.enter_context(
            _verified_dmg(dmg_path, app, identity)
        )
        artifact_states[dmg_path] = dmg_state

        actual_artifacts = {
            zip_path: (zip_info["zip_size"], zip_info["zip_sha256"]),
            dmg_path: (dmg_info["dmg_size"], dmg_info["dmg_sha256"]),
            appcast_path: (len(appcast), sha256_bytes(appcast)),
        }
        for path, (actual_size, actual_sha) in actual_artifacts.items():
            rel_path = path.relative_to(release_dir).as_posix()
            try:
                unchanged = _artifact_file_state(path) == artifact_states[path]
            except FileNotFoundError:
                unchanged = False
            if not unchanged:
                raise SyncError(
                    f"release artifact changed during verification: {rel_path}"
                )
            entry = manifest_artifacts[rel_path]
            if entry.get("size") != actual_size or entry.get("sha256") != actual_sha:
                raise SyncError(f"manifest hash/size mismatch for {rel_path}")

        result = {
            **app_meta,
            "tag": tag,
            "dmg": str(dmg_path),
            "zip": str(zip_path),
            "appcast": str(appcast_path),
            "zip_sha256": zip_info["zip_sha256"],
            "dmg_sha256": dmg_info["dmg_sha256"],
            "zip_size": zip_info["zip_size"],
            "dmg_size": dmg_info["dmg_size"],
        }
        if _retained_dmg_mount is not None:
            result["mounted_app"] = mounted_app
        return result


def verify_installed_app(app: Path = INSTALLED_APP) -> dict:
    identity = current_identity()
    meta = verify_app_bundle(
        app,
        profile=read_plist(app / "Contents/Info.plist").get("CleanerBuildProfile", "local"),
        identity=identity,
        strict_preview=False,
        strict_resources=False,
    )
    profile = meta["profile"]
    manifest_path = RELEASE / "manifest.json"
    manifest = (
        cleaner_schema.load_json(manifest_path)
        if manifest_path.is_file()
        else None
    )
    if profile == "release" and manifest is not None:
        cleaner_verify.verify_manifest_against_app(
            app,
            manifest,
            release_dir=RELEASE,
            root_sha1=identity["root_sha1"],
            run_fn=run,
        )
    appcast_path = (
        RELEASE / "artifacts/appcast.xml"
        if profile == "release"
        else FEED / "appcast.xml"
    )
    if appcast_path.is_file():
        appcast_bytes = appcast_path.read_bytes()
        zip_name = f"Cleaner-{meta['version']}-{meta['build']}-arm64.zip"
        tag = f"v{meta['version']}-cleaner.{meta['patch_revision']}"
        expected_url = (
            f"{GITHUB_REPO_URL}/releases/download/{tag}/{zip_name}"
            if profile == "release"
            else None
        )
        if profile == "release":
            archive_path = appcast_path.parent / zip_name
        else:
            local_meta = parse_and_verify_appcast(appcast_bytes)
            archive_path = appcast_path.parent / Path(local_meta["url"]).name
        parse_and_verify_appcast(
            appcast_bytes,
            expected_version=meta["version"],
            expected_build=meta["build"],
            expected_url=expected_url,
            expected_length=archive_path.stat().st_size
            if archive_path is not None and archive_path.is_file()
            else None,
            public_key_b64=(KEYS / "sparkle_ed25519.pub").read_text().strip(),
            archive_path=archive_path
            if archive_path is not None and archive_path.is_file()
            else None,
        )
    agent = run(["launchctl", "print", f"gui/{os.getuid()}/com.lwh.CleanerX.Sync"], check=False)
    if agent.returncode != 0:
        raise SyncError("Cleaner sync LaunchAgent com.lwh.CleanerX.Sync is not loaded")
    return meta


def fetch_url_bytes(url: str) -> bytes:
    return cleaner_network.fetch_bytes(
        url,
        proxy=network_proxy(),
        run_fn=run,
        connect_timeout=8,
        max_time=int(CURL_MAX_TIME),
        timeout=45,
    )


def verify_public_feed(
    expected_build: int,
    *,
    expected_version: str | None = None,
    expected_tag: str | None = None,
    attempts: int = 18,
    sleep_seconds: float = 5,
) -> dict:
    last_error = ""
    expected_tag = expected_tag or (
        f"v{expected_version}-cleaner.{PATCH_REVISION}" if expected_version else None
    )
    for attempt in range(attempts):
        try:
            xml_bytes = fetch_url_bytes(PUBLIC_FEED_URL)
            expected_url = (
                f"{GITHUB_REPO_URL}/releases/download/{expected_tag}/Cleaner-{expected_version}-{expected_build}-arm64.zip"
                if expected_tag and expected_version
                else None
            )
            meta = parse_and_verify_appcast(
                xml_bytes,
                expected_version=expected_version,
                expected_build=expected_build,
                expected_url=expected_url,
            )
            with tempfile.TemporaryDirectory(prefix="cleaner-public-verify-") as temp_dir:
                archive = Path(temp_dir) / Path(meta["url"]).name
                archive.write_bytes(fetch_url_bytes(meta["url"]))
                if archive.stat().st_size != meta["length"]:
                    raise SyncError(
                        f"downloaded archive size {archive.stat().st_size} != {meta['length']}"
                    )
                public_key = (KEYS / "sparkle_ed25519.pub").read_text().strip()
                verify_archive_signature(public_key, meta["signature"], archive)
                local_zip = RELEASE / "artifacts" / Path(meta["url"]).name
                if local_zip.is_file() and sha256_file(local_zip) != sha256_file(archive):
                    raise SyncError("public archive SHA-256 differs from local release ZIP")
            return meta
        except SyncError as exc:
            last_error = str(exc)
        if attempt + 1 < attempts and sleep_seconds > 0:
            time.sleep(sleep_seconds)
    raise SyncError(f"public feed verification failed: {last_error}")


USE_INSTRUCTIONS = """Cleaner 首次打开说明

1. 把 Cleaner.app 拖到 Applications。
2. 推出 DMG 后，在“应用程序”里打开 Cleaner。
3. 如果 macOS 提示“无法验证开发者”：
   - 打开“系统设置 → 隐私与安全性”，在底部点击“仍要打开”；
   - 或在终端执行：
     xattr -dr com.apple.quarantine /Applications/Cleaner.app
   然后重新打开 Cleaner。

这个版本使用本机自签证书，没有 Apple Developer ID 公证；
首次打开需要手动确认一次。后续更新如果再次被拦截，用同样方式放行即可。
"""


def write_use_instructions(path: Path) -> None:
    atomic_write_text(path, USE_INSTRUCTIONS)


def release_notes(version: str, build: int, upstream: dict) -> str:
    return "\n".join(
        [
            f"Cleaner {version} (build {build})",
            f"基于 Mole {upstream['version']} ({upstream['build']}) 构建。",
            "",
            "本次更新同步 Mole 上游界面与功能改进，并适配许可证、首次引导和界面渲染相关补丁锚点。",
            "继续复用 Mole 原始 GUI 实现，保留 Cleaner 品牌、蓝月环星图标、完整免费功能和空会员入口。",
            "",
            "首次安装请下载 DMG，把 Cleaner.app 拖到 Applications。",
            "本版本使用本机自签证书，没有 Apple Developer ID 公证；",
            "首次打开若被系统拦截，请在“系统设置 → 隐私与安全性”选择“仍要打开”，",
            "或执行 xattr -dr com.apple.quarantine /Applications/Cleaner.app。",
            "",
            "后续版本通过应用内 Sparkle 更新。",
        ]
    )


def create_release_dmg(app: Path, dmg_root: Path, dmg_path: Path) -> None:
    if dmg_root.exists():
        shutil.rmtree(dmg_root)
    dmg_root.mkdir(parents=True)
    run(["ditto", str(app), str(dmg_root / "Cleaner.app")])
    (dmg_root / "Applications").symlink_to("/Applications")
    write_use_instructions(dmg_root / "使用说明.txt")
    if dmg_path.exists():
        dmg_path.unlink()
    command = [
        "hdiutil",
        "create",
        "-volname",
        "Cleaner",
        "-srcfolder",
        str(dmg_root),
        "-ov",
        "-format",
        "UDZO",
        str(dmg_path),
    ]
    for attempt in range(3):
        result = run(command, check=False, timeout=600)
        if result.returncode == 0 and dmg_path.is_file():
            return
        detail = (result.stderr or result.stdout or "").strip()
        if attempt == 2:
            raise SyncError(f"hdiutil create failed after 3 attempts: {detail}")
        log(f"hdiutil create failed (attempt {attempt + 1}/3), retrying: {detail.splitlines()[-1] if detail else 'unknown error'}")
        if dmg_path.exists():
            dmg_path.unlink()
        time.sleep(3)


def expected_release_tag(version: str, patch_revision: int | None = None) -> str:
    revision = PATCH_REVISION if patch_revision is None else patch_revision
    return f"v{version}-cleaner.{revision}"


def check_release_git_state(tag: str) -> str:
    branch = run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=ROOT).stdout.strip()
    if branch != "main":
        raise SyncError(f"release requires branch main, current branch is {branch}")
    status = run(["git", "status", "--porcelain"], cwd=ROOT).stdout.strip()
    if status:
        raise SyncError(f"working tree is not clean; commit and push first:\n{status}")
    run(git_network_args(["git", "fetch", "origin", "main"]), cwd=ROOT)
    head = run(["git", "rev-parse", "HEAD"], cwd=ROOT).stdout.strip()
    origin_main = run(["git", "rev-parse", "origin/main"], cwd=ROOT).stdout.strip()
    if head != origin_main:
        raise SyncError(f"HEAD ({head}) != origin/main ({origin_main}); push before release")
    local_tag = run(["git", "rev-parse", "-q", "--verify", f"refs/tags/{tag}"], cwd=ROOT, check=False)
    if local_tag.returncode == 0:
        raise SyncError(f"local git tag already exists: {tag}")
    remote_tag = run(
        git_network_args(["git", "ls-remote", "--tags", "origin", f"refs/tags/{tag}"]),
        cwd=ROOT,
        check=False,
    )
    if remote_tag.returncode == 0 and (remote_tag.stdout or "").strip():
        raise SyncError(f"remote git tag already exists: {tag}")
    remote_release = run(
        ["gh", "release", "view", tag, "--repo", GITHUB_REPO, "--json", "tagName,isDraft"],
        check=False,
    )
    if remote_release.returncode == 0:
        raise SyncError(f"GitHub release already exists for tag {tag}")
    return head


def build_release_bundle(tag: str | None, identity: dict, upstream: dict) -> dict:
    version = upstream["version"]
    build_version = upstream["build"] * 1000 + PATCH_REVISION
    tag = tag or expected_release_tag(version)
    if tag != expected_release_tag(version):
        raise SyncError(
            f"tag {tag} does not match expected {expected_release_tag(version)}"
        )
    source_state = cleaner_provenance.require_clean_source(ROOT, run_fn=run)
    ensure_dirs()
    staging_base = STATE / "release-staging"
    staging_base.mkdir(parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix="build-", dir=str(staging_base)))
    try:
        artifacts = work_dir / "artifacts"
        artifacts.mkdir(parents=True)
        log(f"building arm64 release {tag} from Mole {version} ({upstream['build']})")
        app = stage_app(
            identity,
            upstream,
            arch="arm64",
            feed_url=PUBLIC_FEED_URL,
            release=True,
            staging_root=work_dir,
        )
        verify_app_bundle(
            app,
            profile="release",
            identity=identity,
            upstream=upstream,
            expected_build=build_version,
        )
        zip_name = f"Cleaner-{version}-{build_version}-arm64.zip"
        dmg_name = f"Cleaner-{version}-{build_version}-arm64.dmg"
        zip_path = artifacts / zip_name
        dmg_path = artifacts / dmg_name
        appcast_path = artifacts / "appcast.xml"
        run(
            [
                "ditto",
                "-c",
                "-k",
                "--sequesterRsrc",
                "--keepParent",
                str(app),
                str(zip_path),
            ]
        )
        signature = sign_zip(KEYS / "sparkle_ed25519.seed", zip_path)
        download_url = f"{GITHUB_REPO_URL}/releases/download/{tag}/{zip_name}"
        atomic_write_text(
            appcast_path,
            make_appcast(
                version,
                build_version,
                zip_name,
                signature,
                zip_path.stat().st_size,
                feed_url=PUBLIC_FEED_URL,
                download_url=download_url,
                minimum_system_version=upstream.get(
                    "minimum_system_version", MINIMUM_SYSTEM_VERSION
                ),
            ),
        )
        create_release_dmg(app, work_dir / "dmg-root", dmg_path)
        sign_single_path(dmg_path, identity)
        shutil.rmtree(work_dir / "dmg-root", ignore_errors=True)
        shutil.rmtree(work_dir / "app-staging", ignore_errors=True)

        fingerprint = input_fingerprint()
        app_tree = cleaner_verify.tree_digest(app)
        main_binary = app / "Contents/MacOS/Cleaner"
        helper = app / "Contents/Library/LaunchServices" / HELPER_ID
        info_plist = app / "Contents/Info.plist"
        app_files = {
            "main_binary_sha256": sha256_file(main_binary),
            "helper_sha256": sha256_file(helper),
            "info_plist_sha256": sha256_file(info_plist),
        }
        tracked_paths = [app, zip_path, dmg_path, appcast_path]
        manifest_artifacts: dict[str, dict] = {}
        for path in tracked_paths:
            if path.is_file():
                rel = str(path.relative_to(work_dir))
                manifest_artifacts[rel] = {
                    "size": path.stat().st_size,
                    "sha256": sha256_file(path),
                }
        manifest = {
            "tag": tag,
            "version": version,
            "upstream_version": upstream["version"],
            "upstream_build": upstream["build"],
            "build": build_version,
            "patch_revision": PATCH_REVISION,
            "architecture": "arm64",
            "feed_url": PUBLIC_FEED_URL,
            **cleaner_provenance.manifest_source_fields(source_state),
            "minimum_system_version": upstream.get(
                "minimum_system_version", MINIMUM_SYSTEM_VERSION
            ),
            "app_tree": app_tree,
            "files": app_files,
            "input_fingerprint": fingerprint["digest"],
            "input_files": fingerprint["files"],
            "artifacts": manifest_artifacts,
            "build_environment": cleaner_provenance.toolchain_metadata(run_fn=run),
            "built_at": datetime.now(timezone.utc).isoformat(),
        }
        cleaner_schema.write_json(work_dir / "manifest.json", manifest)
        info = verify_release_directory(work_dir, identity=identity)
        info["manifest"] = manifest
    except BaseException:
        shutil.rmtree(work_dir, ignore_errors=True)
        raise

    cleaner_schema.backup_legacy_files(
        [RELEASE / "manifest.json", RELEASE / "release.json"],
        STATE / "backups",
    )
    atomic_replace_dir(work_dir, RELEASE)
    return {
        "tag": tag,
        "version": version,
        "upstream_build": upstream["build"],
        "build": build_version,
        "patch_revision": PATCH_REVISION,
        "architecture": "arm64",
        "feed_url": PUBLIC_FEED_URL,
        "dmg": str(RELEASE / "artifacts" / dmg_name),
        "zip": str(RELEASE / "artifacts" / zip_name),
        "appcast": str(RELEASE / "artifacts" / "appcast.xml"),
        "uploaded": False,
        "input_fingerprint": manifest["input_fingerprint"],
    }


def verify_remote_assets(tag: str, artifacts_dir: Path, expected_names: list[str]) -> dict:
    info = run(
        ["gh", "release", "view", tag, "--repo", GITHUB_REPO, "--json", "tagName,isDraft,isPrerelease,targetCommitish,assets,url"],
        check=False,
    )
    if info.returncode != 0:
        raise SyncError(f"cannot inspect GitHub release {tag}: {info.stderr.strip()}")
    data = json.loads(info.stdout)
    assets = data.get("assets") or []
    asset_names = sorted(asset.get("name", "") for asset in assets)
    if sorted(expected_names) != asset_names:
        raise SyncError(f"release {tag} assets {asset_names} != expected {sorted(expected_names)}")

    with tempfile.TemporaryDirectory(prefix="cleaner-gh-verify-") as temp_dir:
        download_dir = Path(temp_dir)
        for asset in assets:
            name = asset["name"]
            local_file = artifacts_dir / name
            if not local_file.is_file():
                raise SyncError(f"local release asset missing: {name}")
            local_size = local_file.stat().st_size
            local_sha = sha256_file(local_file)
            if asset.get("size") is not None and asset["size"] != local_size:
                raise SyncError(
                    f"remote asset {name} size {asset['size']} != local {local_size}"
                )
            digest = asset.get("digest")
            if isinstance(digest, str) and digest.startswith("sha256:"):
                if digest.split(":", 1)[1].lower() != local_sha.lower():
                    raise SyncError(f"remote asset {name} digest mismatch")
            run(
                [
                    "gh",
                    "release",
                    "download",
                    tag,
                    "--repo",
                    GITHUB_REPO,
                    "--pattern",
                    name,
                    "--dir",
                    str(download_dir),
                ],
                timeout=120,
            )
            downloaded = download_dir / name
            if not downloaded.is_file():
                raise SyncError(f"downloaded release asset is missing: {name}")
            if downloaded.stat().st_size != local_size:
                raise SyncError(f"downloaded asset {name} size differs from local")
            if sha256_file(downloaded) != local_sha:
                raise SyncError(f"downloaded asset {name} SHA-256 differs from local")
            if name == "appcast.xml" and downloaded.read_bytes() != local_file.read_bytes():
                raise SyncError("downloaded appcast.xml content differs from local appcast.xml")
    return data


def publish_release(
    tag: str,
    info: dict,
    *,
    prerelease: bool = False,
    draft: bool = False,
) -> dict:
    head = check_release_git_state(tag)
    verified = verify_release_directory(
        RELEASE, require_current_fingerprint=True
    )
    manifest = cleaner_schema.load_json(RELEASE / "manifest.json")
    source_state = cleaner_provenance.git_state(ROOT, run_fn=run)
    if source_state["dirty"]:
        raise SyncError("working tree is not clean at publish time")
    if source_state["head"] != head:
        raise SyncError(
            f"publish target {head} differs from current HEAD {source_state['head']}"
        )
    cleaner_provenance.verify_manifest_source(manifest, source_state)
    if manifest.get("tag") != tag:
        raise SyncError(f"prebuilt release tag {manifest.get('tag')} != requested {tag}")
    if manifest.get("input_fingerprint") != input_fingerprint()["digest"]:
        raise SyncError(
            "prebuilt release was produced by a different script/asset fingerprint; rerun --build-only after committing"
        )

    artifacts_dir = RELEASE / "artifacts"
    dmg_path = Path(verified["dmg"])
    zip_path = Path(verified["zip"])
    appcast_path = Path(verified["appcast"])
    version = verified["version"]
    build_version = verified["build"]
    notes = release_notes(
        version,
        build_version,
        {"version": manifest["upstream_version"], "build": manifest["upstream_build"]},
    )
    expected_names = [dmg_path.name, zip_path.name, appcast_path.name]
    is_formal = not prerelease and not draft

    args = [
        "gh",
        "release",
        "create",
        tag,
        str(dmg_path),
        str(zip_path),
        str(appcast_path),
        "--repo",
        GITHUB_REPO,
        "--title",
        f"Cleaner {version} (build {build_version})",
        "--notes",
        notes,
        "--target",
        head,
    ]
    if prerelease:
        args.append("--prerelease")
    if draft or is_formal:
        args.append("--draft")
    elif not prerelease:
        args.append("--latest")

    state = json.loads((RELEASE / "release.json").read_text(encoding="utf-8")) if (RELEASE / "release.json").exists() else {}
    state.update(
        {
            "tag": tag,
            "version": version,
            "upstream_build": manifest["upstream_build"],
            "build": build_version,
            "patch_revision": PATCH_REVISION,
            "architecture": "arm64",
            "feed_url": PUBLIC_FEED_URL,
            "dmg": str(dmg_path),
            "zip": str(zip_path),
            "appcast": str(appcast_path),
            "input_fingerprint": manifest["input_fingerprint"],
            "target_commit": head,
            "uploaded": False,
        }
    )

    if is_formal:
        try:
            run(args)
        except BaseException as exc:
            cleanup_draft_release(tag)
            raise SyncError(f"draft release creation failed: {exc}") from exc
    else:
        run(args)
    if draft:
        remote = verify_remote_assets(tag, artifacts_dir, expected_names)
        if not remote.get("isDraft"):
            raise SyncError(f"release {tag} expected to remain draft")
        state["uploaded"] = True
        state["draft"] = True
        state["release_url"] = remote.get("url", f"{GITHUB_REPO_URL}/releases/tag/{tag}")
        cleaner_schema.write_json(
            RELEASE / "release.json",
            state,
            backup_root=STATE / "backups",
            backup_label="release",
        )
        log(f"draft published: {state['release_url']}")
        return state

    if prerelease:
        remote = verify_remote_assets(tag, artifacts_dir, expected_names)
        state["uploaded"] = True
        state["prerelease"] = True
        state["release_url"] = remote.get("url", f"{GITHUB_REPO_URL}/releases/tag/{tag}")
        cleaner_schema.write_json(
            RELEASE / "release.json",
            state,
            backup_root=STATE / "backups",
            backup_label="release",
        )
        log(f"prerelease published: {state['release_url']}")
        return state

    try:
        remote_draft = verify_remote_assets(tag, artifacts_dir, expected_names)
        if not remote_draft.get("isDraft"):
            raise SyncError(f"expected {tag} to still be a draft before publishing")
    except BaseException as exc:
        cleanup_draft_release(tag)
        raise SyncError(f"draft verification failed, draft release cleaned up: {exc}") from exc

    run(
        [
            "gh",
            "release",
            "edit",
            tag,
            "--repo",
            GITHUB_REPO,
            "--draft=false",
            "--prerelease=false",
            "--latest=true",
        ]
    )
    state["uploaded"] = True
    state["draft"] = False
    state["release_url"] = f"{GITHUB_REPO_URL}/releases/tag/{tag}"
    cleaner_schema.write_json(
        RELEASE / "release.json",
        state,
        backup_root=STATE / "backups",
        backup_label="release",
    )

    latest = run(
        ["gh", "api", f"repos/{GITHUB_REPO}/releases/latest"],
        check=True,
    )
    latest_data = json.loads(latest.stdout)
    if latest_data.get("tag_name") != tag:
        raise SyncError(
            f"GitHub latest tag is {latest_data.get('tag_name')}, expected {tag}"
        )
    public_info = verify_public_feed(
        build_version,
        expected_version=version,
        expected_tag=tag,
    )
    state["verified_public_feed"] = True
    state["public_build"] = public_info["build"]
    cleaner_schema.write_json(
        RELEASE / "release.json",
        state,
        backup_root=STATE / "backups",
        backup_label="release",
    )
    log(f"published {tag}: {state['release_url']}")
    return state


def cleanup_draft_release(tag: str) -> None:
    view = run(
        ["gh", "release", "view", tag, "--repo", GITHUB_REPO, "--json", "isDraft"],
        check=False,
    )
    if view.returncode != 0:
        return
    try:
        data = json.loads(view.stdout)
    except json.JSONDecodeError:
        return
    if data.get("isDraft"):
        run(
            [
                "gh",
                "release",
                "delete",
                tag,
                "--repo",
                GITHUB_REPO,
                "--yes",
                "--cleanup-tag",
            ],
            check=False,
        )


def release_once(
    *,
    tag: str | None = None,
    upload: bool = True,
    prerelease: bool = False,
    draft: bool = False,
) -> dict:
    with build_lock():
        ensure_dirs()
        identity = current_identity()
        upstream = upstream_metadata(SOURCE_APP)
        expected_tag = expected_release_tag(upstream["version"])
        if tag is not None and tag != expected_tag:
            raise SyncError(f"tag {tag} does not match expected {expected_tag}")
        if upload:
            info = {"tag": tag or expected_tag}
            return publish_release(
                tag or expected_tag,
                info,
                prerelease=prerelease,
                draft=draft,
            )
        return build_release_bundle(tag, identity, upstream)


class FeedHandler(SimpleHTTPRequestHandler):
    def log_message(self, format_string, *args):
        log(f"feed: {self.address_string()} {format_string % args}")


def serve_feed() -> None:
    FEED.mkdir(parents=True, exist_ok=True)
    handler = lambda *args, **kwargs: FeedHandler(
        *args, directory=str(FEED), **kwargs
    )
    server = ThreadingHTTPServer(("127.0.0.1", FEED_PORT), handler)
    log(f"serving {FEED} at {FEED_BASE}")
    try:
        server.serve_forever()
    finally:
        server.server_close()


LOCAL_ARCHIVE_AUDIT_INTERVAL = 600
HEALTHY_STATUS_INTERVAL = 60


def _archive_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


class FeedArchiveAudit:
    """Remember a successful local ZIP check for the current daemon only."""

    def __init__(self) -> None:
        self._checked_archive: (
            tuple[Path, str | None, tuple[int, int, int, int, int]] | None
        ) = None
        self._checked_at = 0.0

    def invalidate(self) -> None:
        self._checked_archive = None

    def matches(
        self, path: Path, expected_size: int | None, expected_digest: str | None
    ) -> bool:
        metadata = path.stat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size != expected_size:
            self.invalidate()
            return False
        identity = _archive_identity(metadata)
        checked_archive = (path, expected_digest, identity)
        if (
            checked_archive == self._checked_archive
            and time.monotonic() - self._checked_at < LOCAL_ARCHIVE_AUDIT_INTERVAL
        ):
            return True

        self.invalidate()
        with cleaner_timing.measure("sync.archive_sha256"):
            digest = sha256_file(path)
        if digest != expected_digest or _archive_identity(path.stat()) != identity:
            return False
        self._checked_archive = checked_archive
        self._checked_at = time.monotonic()
        return True


def daemon(interval: int) -> None:
    ensure_dirs()
    status_path = STATE / "sync-status.json"
    try:
        sync_status = cleaner_health.load_sync_status(status_path)
    except SyncError:
        sync_status = cleaner_health.new_sync_status()
    runtime_fingerprint = input_fingerprint()["digest"]
    archive_audit = FeedArchiveAudit()
    last_healthy_status_write = None
    reload_requested = False
    handler = lambda *args, **kwargs: FeedHandler(
        *args, directory=str(FEED), **kwargs
    )
    server = None
    for attempt in range(30):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", FEED_PORT), handler)
            break
        except OSError as exc:
            log(f"feed port {FEED_PORT} not ready ({exc}), retry {attempt + 1}/30")
            time.sleep(1)
    if server is None:
        raise SyncError(f"could not bind 127.0.0.1:{FEED_PORT} after retries")

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    log(f"serving {FEED} at {FEED_BASE}")
    try:
        while True:
            with cleaner_timing.measure("sync.fingerprint"):
                current_fingerprint = input_fingerprint()["digest"]
            if current_fingerprint != runtime_fingerprint:
                log("source fingerprint changed; reloading sync daemon")
                reload_requested = True
                break
            if not cleaner_health.can_attempt(
                sync_status, current_fingerprint, now=time.time()
            ):
                time.sleep(interval)
                continue
            if needs_rebuild(current_fingerprint, archive_audit=archive_audit):
                archive_audit.invalidate()
                sync_status = cleaner_health.record_attempt(
                    sync_status, current_fingerprint, now=time.time()
                )
                cleaner_health.write_sync_status(status_path, sync_status)
                try:
                    state = build_once(install=False)
                    sync_status = cleaner_health.record_success(
                        sync_status,
                        current_fingerprint,
                        version=state.get("version"),
                        upstream_build=state.get("upstream_build"),
                        build=state.get("build"),
                        archive=state.get("archive"),
                        archive_size=state.get("archive_size"),
                        archive_sha256=state.get("archive_sha256"),
                        feed_version=state.get("version"),
                        feed_build=state.get("build"),
                    )
                    cleaner_health.write_sync_status(status_path, sync_status)
                    last_healthy_status_write = time.monotonic()
                except Exception as exc:
                    sync_status = cleaner_health.record_failure(
                        sync_status,
                        current_fingerprint,
                        str(exc),
                        interval=interval,
                    )
                    cleaner_health.write_sync_status(status_path, sync_status)
                    log(f"sync failed, keeping previous feed: {exc}")
            else:
                was_healthy = sync_status.status == "healthy"
                sync_status = cleaner_health.record_healthy_check(
                    sync_status, current_fingerprint, now=time.time()
                )
                now = time.monotonic()
                if (
                    not was_healthy
                    or last_healthy_status_write is None
                    or now - last_healthy_status_write >= HEALTHY_STATUS_INTERVAL
                ):
                    cleaner_health.write_sync_status(status_path, sync_status)
                    last_healthy_status_write = now
            time.sleep(interval)
    except KeyboardInterrupt:
        log("sync daemon stopped")
    finally:
        server.shutdown()
        server.server_close()
    if reload_requested:
        os.execv(
            sys.executable,
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "daemon",
                "--interval",
                str(interval),
            ],
        )


def build_once(*, install: bool = False) -> dict:
    with build_lock():
        return _build_once(install=install)


def _publish_local_archive(staged: Path, destination: Path, digest: str) -> None:
    if destination.is_file() and sha256_file(destination) == digest:
        return
    incoming = destination.with_name(f".{destination.name}.incoming.{os.getpid()}")
    try:
        shutil.copy2(staged, incoming)
        if sha256_file(incoming) != digest:
            raise SyncError(f"local feed copy does not match verified ZIP: {destination}")
        os.replace(incoming, destination)
    finally:
        incoming.unlink(missing_ok=True)


def _build_once(*, install: bool = False) -> dict:
    ensure_dirs()
    identity = current_identity()
    upstream = upstream_metadata(SOURCE_APP)
    log(
        f"building from Mole {upstream['version']} ({upstream['build']}), patch revision {PATCH_REVISION}"
    )
    staging_base = STATE / "staging"
    staging_base.mkdir(parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix="local-build-", dir=str(staging_base)))
    state: dict = {}
    previous_archives: set[str] = set()
    try:
        temp_app = stage_app(
            identity,
            upstream,
            feed_url=f"{FEED_BASE}/appcast.xml",
            release=False,
            staging_root=work_dir,
        )
        verify_app_bundle(
            temp_app,
            profile="local",
            identity=identity,
            require_exact_arm64=False,
        )
        build_version = upstream["build"] * 1000 + PATCH_REVISION
        temp_zip = work_dir / f"Cleaner-{upstream['version']}-{build_version}.zip"
        run(
            [
                "ditto",
                "-c",
                "-k",
                "--sequesterRsrc",
                "--keepParent",
                str(temp_app),
                str(temp_zip),
            ]
        )
        zip_digest = sha256_file(temp_zip)
        zip_size = temp_zip.stat().st_size
        archive_name = (
            f"Cleaner-{upstream['version']}-{build_version}-{zip_digest[:12]}.zip"
        )
        signature = sign_zip(KEYS / "sparkle_ed25519.seed", temp_zip)
        appcast = make_appcast(
            upstream["version"],
            build_version,
            archive_name,
            signature,
            zip_size,
            feed_url=f"{FEED_BASE}/appcast.xml",
            minimum_system_version=upstream.get(
                "minimum_system_version", MINIMUM_SYSTEM_VERSION
            ),
        )
        parse_and_verify_appcast(
            appcast.encode("utf-8"),
            expected_version=upstream["version"],
            expected_build=build_version,
            expected_url=f"{FEED_BASE}/{archive_name}",
            expected_length=temp_zip.stat().st_size,
            public_key_b64=(KEYS / "sparkle_ed25519.pub").read_text().strip(),
            archive_path=temp_zip,
        )
        staged_zip = work_dir / archive_name
        temp_zip.rename(staged_zip)
        verify_zip_matches_app(staged_zip, temp_app)

        existing_appcast = FEED / "appcast.xml"
        if existing_appcast.exists():
            try:
                old_root = ET.fromstring(existing_appcast.read_bytes())
                old_enclosure = old_root.find(".//enclosure")
                if old_enclosure is not None and old_enclosure.attrib.get("url"):
                    previous_archives.add(Path(old_enclosure.attrib["url"]).name)
            except ET.ParseError:
                pass

        feed_zip = FEED / archive_name
        _publish_local_archive(staged_zip, feed_zip, zip_digest)
        atomic_write_text(FEED / "preview12.xml", appcast)
        atomic_write_text(FEED / "appcast.xml", appcast)
        atomic_replace_dir(temp_app, BUILD_APP)
        if install:
            install_copy(BUILD_APP, INSTALLED_APP)

        fingerprint = input_fingerprint()
        state = {
            "version": upstream["version"],
            "upstream_build": upstream["build"],
            "build": build_version,
            "patch_revision": PATCH_REVISION,
            "archive": archive_name,
            "archive_size": zip_size,
            "archive_sha256": zip_digest,
            "input_fingerprint": fingerprint["digest"],
            "input_files": fingerprint["files"],
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        cleaner_schema.write_json(
            STATE / "state.json",
            state,
            backup_root=STATE / "backups",
            backup_label="state",
        )
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

    keep = {state["archive"], *previous_archives}
    for stale_zip in FEED.glob("Cleaner-*.zip"):
        if stale_zip.name not in keep:
            try:
                stale_zip.unlink()
            except OSError as exc:
                log(f"warning: failed to remove stale local archive {stale_zip.name}: {exc}")
    log(f"feed ready: {archive_name}")
    return state


def needs_rebuild(
    fingerprint: str | None = None, *, archive_audit: FeedArchiveAudit | None = None
) -> bool:
    try:
        upstream = upstream_metadata(SOURCE_APP, verify_signature=False)
        state = json.loads((STATE / "state.json").read_text(encoding="utf-8"))
        if fingerprint is None:
            fingerprint = input_fingerprint()["digest"]
        if (
            state.get("version") != upstream["version"]
            or state.get("upstream_build") != upstream["build"]
            or state.get("patch_revision") != PATCH_REVISION
            or state.get("input_fingerprint") != fingerprint
        ):
            return True
        appcast_path = FEED / "appcast.xml"
        if not appcast_path.exists():
            return True
        root = ET.fromstring(appcast_path.read_bytes())
        build_text = root.findtext(f".//{{{SPARKLE_NS}}}version")
        if build_text != str(state.get("build")):
            return True
        enclosure = root.find(".//enclosure")
        if enclosure is None:
            return True
        archive_name = state.get("archive", "")
        if Path(enclosure.attrib.get("url", "")).name != archive_name:
            return True
        if not archive_name:
            return True
        if archive_audit is None:
            archive_audit = FeedArchiveAudit()
        return not archive_audit.matches(
            FEED / archive_name, state.get("archive_size"), state.get("archive_sha256")
        )
    except Exception:
        return True


def install_launch_agent() -> Path:
    agent_dir = Path.home() / "Library/LaunchAgents"
    agent_dir.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    label = "com.lwh.CleanerX.Sync"
    plist_path = agent_dir / f"{label}.plist"
    plist = {
        "Label": label,
        "ProgramArguments": [
            "/usr/bin/python3",
            str(ROOT / "tools/cleaner_sync.py"),
            "daemon",
            "--interval",
            "20",
        ],
        "RunAtLoad": True,
        "KeepAlive": True,
        "StandardOutPath": str(LOGS / "launchd.out.log"),
        "StandardErrorPath": str(LOGS / "launchd.err.log"),
    }
    write_plist(plist_path, plist)
    run(["launchctl", "bootout", f"gui/{os.getuid()}/{label}"], check=False)
    run(["launchctl", "bootstrap", f"gui/{os.getuid()}", str(plist_path)])
    return plist_path


def status_report() -> dict:
    return cleaner_health.collect_status(
        STATE,
        FEED,
        STATE / "sync-status.json",
        "com.lwh.CleanerX.Sync",
        run,
    )


def _doctor_check(checks: list[dict], name: str, func) -> None:
    try:
        detail = func()
        checks.append({"name": name, "ok": True, "detail": detail})
    except Exception as exc:
        checks.append({"name": name, "ok": False, "detail": str(exc)})


def doctor_report() -> dict:
    checks: list[dict] = []

    def check_upstream():
        upstream = upstream_metadata(SOURCE_APP)
        return {
            "version": upstream["version"],
            "build": upstream["build"],
            "minimum_system_version": upstream.get("minimum_system_version"),
        }

    def check_patches():
        return cleaner_patches.audit_specs(
            SOURCE_APP / "Contents/MacOS/Mole",
            arches=("arm64", "x86_64"),
        )

    def check_identity():
        identity = verify_identity_materials()
        return {"root_sha1": identity["root_sha1"]}

    def check_installed():
        meta = verify_installed_app(INSTALLED_APP)
        return {
            "version": meta["version"],
            "build": meta["build"],
            "profile": meta["profile"],
        }

    def check_sync():
        report = status_report()
        if not report["healthy"]:
            raise SyncError("; ".join(report["issues"]))
        return {
            "status": (report.get("sync_status") or {}).get("status"),
            "build": (report.get("feed") or {}).get("build"),
        }

    def check_network():
        proxy = network_proxy()
        return {
            "mode": "proxy" if proxy else "direct",
            "proxy": cleaner_network.redact_proxy_url(proxy),
        }

    def check_git():
        state = cleaner_provenance.git_state(ROOT, run_fn=run)
        if state["branch"] != "main":
            raise SyncError(f"current branch is {state['branch']}, expected main")
        if state["dirty"]:
            raise SyncError("working tree has uncommitted changes")
        return {
            "branch": state["branch"],
            "head": state["head"],
            "tree": state["tree"],
        }

    def check_install_journal():
        journal = STATE / "install-state.json"
        if journal.exists():
            raise SyncError(f"unfinished install transaction: {journal}")
        return {"pending": False}

    _doctor_check(checks, "upstream", check_upstream)
    _doctor_check(checks, "patches", check_patches)
    _doctor_check(checks, "identity", check_identity)
    _doctor_check(checks, "installed", check_installed)
    _doctor_check(checks, "sync", check_sync)
    _doctor_check(checks, "network", check_network)
    _doctor_check(checks, "git", check_git)
    _doctor_check(checks, "install_transaction", check_install_journal)
    return {"healthy": all(item["ok"] for item in checks), "checks": checks}


def install_release(tag: str | None = None, dmg_path: Path | None = None) -> dict:
    manifest_path = RELEASE / "manifest.json"
    if not manifest_path.is_file():
        raise SyncError("release manifest missing; run release --build-only first")
    manifest = cleaner_schema.load_json(manifest_path)
    manifest_tag = manifest.get("tag")
    if tag is not None and manifest_tag != tag:
        raise SyncError(f"manifest tag {manifest_tag} != requested {tag}")
    identity = current_identity()
    with ExitStack() as mounts:
        verified = verify_release_directory(
            RELEASE,
            identity=identity,
            require_current_fingerprint=False,
            _retained_dmg_mount=mounts if dmg_path is None else None,
        )
        if dmg_path is None:
            dmg = Path(verified["dmg"])
            source_app = verified["mounted_app"]
        else:
            dmg = Path(dmg_path)
            if not dmg.is_file():
                raise SyncError(f"DMG not found: {dmg}")
            expected_entry = (manifest.get("artifacts") or {}).get(
                f"artifacts/{dmg.name}"
            )
            if not expected_entry:
                raise SyncError(
                    f"DMG {dmg.name} is not the artifact recorded by release manifest"
                )
            if (
                dmg.stat().st_size != expected_entry.get("size")
                or sha256_file(dmg) != expected_entry.get("sha256")
            ):
                raise SyncError(f"DMG hash/size mismatch: {dmg}")
            verify_dmg_contents(dmg, RELEASE / "Cleaner.app", identity)
            source_app = mounts.enter_context(
                _mount_readonly_dmg(dmg, prefix="cleaner-install-release-")
            )

        def validate_bundle(path: Path) -> None:
            verify_app_bundle(
                path,
                profile="release",
                identity=identity,
                expected_build=manifest["build"],
            )
            cleaner_verify.verify_manifest_against_app(
                path,
                manifest,
                release_dir=RELEASE,
                root_sha1=identity["root_sha1"],
                run_fn=run,
            )

        with cleaner_timing.measure("install.transaction"):
            install_result = install_copy(
                source_app,
                INSTALLED_APP,
                launch=True,
                validate_fn=validate_bundle,
                expected_build=int(manifest["build"]),
            )

    installed = verify_installed_app(INSTALLED_APP)
    return {
        "tag": manifest_tag,
        "dmg": str(dmg),
        "installed": installed,
        "install": install_result,
        "launched": True,
    }


def _disassembly_context(
    executable: Path,
    arch: str,
    vm_address: int,
    instructions: int,
) -> list[str]:
    objdump = Path("/Library/Developer/CommandLineTools/usr/bin/llvm-objdump")
    if not objdump.is_file():
        candidate = shutil.which("llvm-objdump")
        if not candidate:
            return []
        objdump = Path(candidate)
    window = max(1, instructions) * 8
    start = max(0, vm_address - window)
    stop = vm_address + window
    try:
        with tempfile.TemporaryDirectory(prefix="cleaner-disasm-") as temp_dir:
            thin = Path(temp_dir) / f"Mole-{arch}"
            run(
                ["lipo", str(executable), "-thin", arch, "-output", str(thin)],
                check=False,
            )
            if not thin.is_file():
                return []
            result = run(
                [
                    str(objdump),
                    "-d",
                    "--no-show-raw-insn",
                    f"--start-address={start}",
                    f"--stop-address={stop}",
                    str(thin),
                ],
                check=False,
            )
    except (OSError, SyncError):
        return []
    lines = []
    for line in (result.stdout or "").splitlines():
        stripped = line.strip()
        if re.match(r"^[0-9a-f]+:", stripped):
            lines.append(stripped)
    return lines


def patch_audit_command(
    mole_app: Path,
    arch: str = "all",
    *,
    context: int = 4,
) -> dict:
    executable = Path(mole_app) / "Contents/MacOS/Mole"
    if not executable.is_file():
        raise SyncError(f"Mole executable missing: {executable}")
    arches = ("arm64", "x86_64") if arch == "all" else (arch,)
    report = cleaner_patches.audit_specs(
        executable,
        arches=arches,
        context_bytes=max(0, context) * 4,
    )
    for spec in report.get("specs", []):
        for match in spec.get("matches", []):
            match["disassembly"] = _disassembly_context(
                executable,
                spec["arch"],
                int(match["vm_address"]),
                context,
            )
    report["context_instructions"] = context
    return report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("setup")
    build = sub.add_parser("build")
    build.add_argument("--install", action="store_true")
    daemon_parser = sub.add_parser("daemon")
    daemon_parser.add_argument("--interval", type=int, default=20)
    sub.add_parser("install-agent")
    status_parser = sub.add_parser("status")
    status_parser.add_argument("--json", action="store_true")
    doctor_parser = sub.add_parser("doctor")
    doctor_parser.add_argument("--json", action="store_true")
    install_release_parser = sub.add_parser("install-release")
    install_release_parser.add_argument("--tag")
    install_release_parser.add_argument("--dmg", type=Path)
    patch_audit_parser = sub.add_parser("patch-audit")
    patch_audit_parser.add_argument("--mole-app", type=Path, default=SOURCE_APP)
    patch_audit_parser.add_argument(
        "--arch", choices=("all", "arm64", "x86_64"), default="all"
    )
    patch_audit_parser.add_argument("--context", type=int, default=4)
    patch_audit_parser.add_argument("--json", action="store_true")
    release_parser = sub.add_parser("release")
    release_parser.add_argument("--tag")
    release_parser.add_argument("--build-only", action="store_true")
    release_parser.add_argument("--prerelease", action="store_true")
    release_parser.add_argument("--draft", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        if args.command == "setup":
            identity = setup_identity()
            log(f"signing identity ready: {CERT_CN} root={identity['root_sha1']}")
            return 0
        if args.command == "build":
            state = build_once(install=args.install)
            log(json.dumps(state, ensure_ascii=False))
            return 0
        if args.command == "daemon":
            daemon(args.interval)
            return 0
        if args.command == "install-agent":
            path = install_launch_agent()
            log(f"launch agent installed: {path}")
            return 0
        if args.command == "status":
            report = status_report()
            if args.json:
                print(json.dumps(report, ensure_ascii=False, indent=2))
            else:
                print(f"healthy: {'yes' if report['healthy'] else 'no'}")
                for issue in report.get("issues", []):
                    print(f"issue: {issue}")
            return 0
        if args.command == "doctor":
            report = doctor_report()
            if args.json:
                print(json.dumps(report, ensure_ascii=False, indent=2))
            else:
                for item in report["checks"]:
                    marker = "ok" if item["ok"] else "FAIL"
                    detail = item["detail"]
                    if (
                        item["name"] == "patches"
                        and item["ok"]
                        and isinstance(detail, dict)
                    ):
                        detail = (
                            f"{len(detail.get('specs', []))} specs, "
                            f"{sum(spec.get('match_count', 0) for spec in detail.get('specs', []))} matches"
                        )
                    elif isinstance(detail, dict):
                        detail = json.dumps(detail, ensure_ascii=False)
                    print(f"{marker}: {item['name']}: {detail}")
            return 0 if report["healthy"] else 1
        if args.command == "install-release":
            result = install_release(args.tag, args.dmg)
            log(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == "patch-audit":
            report = patch_audit_command(
                args.mole_app,
                args.arch,
                context=args.context,
            )
            if args.json:
                print(json.dumps(report, ensure_ascii=False, indent=2))
            else:
                for item in report.get("specs", []):
                    addresses = [
                        hex(match["vm_address"])
                        for match in item.get("matches", [])
                    ]
                    print(
                        f"{item['name']} [{item['arch']}]: "
                        f"{item['masked_count']}/{item['expected_count']} "
                        f"({', '.join(addresses)})"
                    )
            return 0 if report.get("ok") else 1
        if args.command == "release":
            state = release_once(
                tag=args.tag,
                upload=not args.build_only,
                prerelease=args.prerelease,
                draft=args.draft,
            )
            log(json.dumps(state, ensure_ascii=False, indent=2))
            return 0
    except SyncError as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 1
    return 1


if __name__ == "__main__":
    with cleaner_timing.measure("cleaner_sync.total"):
        raise SystemExit(main())
