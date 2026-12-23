#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import fcntl
import json
import math
import os
import plistlib
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import format_datetime
from contextlib import contextmanager
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from macholib.MachO import MachO
from PIL import Image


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
PATCH_REVISION = int(os.environ.get("CLEANER_PATCH_REVISION", "2"))
GITHUB_REPO = "aaa150010/cleaner"
GITHUB_REPO_URL = f"https://github.com/{GITHUB_REPO}"
PUBLIC_FEED_URL = f"{GITHUB_REPO_URL}/releases/latest/download/appcast.xml"


class SyncError(RuntimeError):
    pass


def log(message: str) -> None:
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{stamp}] {message}"
    print(line, flush=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    with (LOGS / "sync.log").open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def run(
    args: list[str],
    *,
    check: bool = True,
    capture: bool = True,
    cwd: Path | None = None,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        args,
        check=False,
        cwd=cwd,
        text=True,
        input=input_text,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise SyncError(f"{' '.join(args)} failed ({result.returncode}): {detail}")
    return result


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
    path.write_bytes(plistlib.dumps(value, fmt=plistlib.FMT_XML, sort_keys=False))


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


def thin_macho_to_arm64(path: Path) -> bool:
    with path.open("rb") as handle:
        magic = handle.read(4)
    if magic not in FAT_MACHO_MAGICS:
        return False
    archs = run(["lipo", "-archs", str(path)]).stdout.split()
    if "arm64" not in archs or "x86_64" not in archs:
        return False
    temporary = path.with_name(path.name + ".arm64")
    mode = path.stat().st_mode
    run(["lipo", str(path), "-thin", "arm64", "-output", str(temporary)])
    temporary.chmod(mode)
    temporary.replace(path)
    return True


def thin_app_to_arm64(app: Path) -> list[str]:
    thinned = []
    for path in sorted(app.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            if thin_macho_to_arm64(path):
                thinned.append(str(path.relative_to(app)))
        except SyncError:
            raise
        except Exception as exc:
            raise SyncError(f"failed to thin {path}: {exc}") from exc
    if not thinned:
        raise SyncError("no fat Mach-O files were thinned to arm64")
    return thinned


def patch_macho_patterns(path: Path, patterns: list[dict]) -> list[str]:
    data = bytearray(path.read_bytes())
    macho = MachO(str(path))
    applied: list[str] = []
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
                blob = bytes(data[start : start + section.size])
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
                data[offset : offset + len(replacement)] = replacement
            applied.append(f"{arch}:{pattern['name']}x{len(matches)}")
    path.write_bytes(data)
    return applied


def replace_same_length(
    path: Path, replacements: list[tuple[bytes, bytes]], *, required: bool = True
) -> int:
    data = path.read_bytes()
    total = 0
    for old, new in replacements:
        if len(old) != len(new):
            raise SyncError(f"replacement length mismatch: {old!r} -> {new!r}")
        count = data.count(old)
        if required and count == 0:
            raise SyncError(f"missing replacement target {old.decode(errors='replace')}")
        data = data.replace(old, new)
        total += count
    path.write_bytes(data)
    return total


def current_identity() -> dict:
    cert = SIGNING / "cert.pem"
    keychain = SIGNING / "cleaner-local.keychain-db"
    password = SIGNING / "keychain-password"
    if not (cert.exists() and keychain.exists() and password.exists()):
        raise SyncError("local signing identity is missing; run `setup` first")
    fingerprint = run(
        ["openssl", "x509", "-in", str(cert), "-noout", "-fingerprint", "-sha1"]
    ).stdout.strip()
    digest = fingerprint.split("=", 1)[1].replace(":", "").upper()
    return {
        "cert": cert,
        "key": SIGNING / "key.pem",
        "keychain": keychain,
        "password_file": password,
        "password": password.read_text().strip(),
        "root_sha1": digest,
    }


def setup_identity() -> dict:
    ensure_dirs()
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
        run(
            [
                "openssl",
                "pkcs12",
                "-export",
                "-legacy",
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
        )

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
            ]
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
            ]
        )
    else:
        run(["security", "unlock-keychain", "-p", password, str(keychain)])

    seed_file = KEYS / "sparkle_ed25519.seed"
    public_file = KEYS / "sparkle_ed25519.pub"
    if not seed_file.exists():
        seed = os.urandom(32)
        seed_file.write_text(base64.b64encode(seed).decode() + "\n")
        seed_file.chmod(0o600)
        private_key = Ed25519PrivateKey.from_private_bytes(seed)
        public = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        public_file.write_text(base64.b64encode(public).decode() + "\n")
    elif not public_file.exists():
        seed = base64.b64decode(seed_file.read_text().strip())
        private_key = Ed25519PrivateKey.from_private_bytes(seed)
        public = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        public_file.write_text(base64.b64encode(public).decode() + "\n")

    return current_identity()


def user_keychains() -> list[str]:
    output = run(["security", "list-keychains", "-d", "user"]).stdout
    values = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        parsed = shlex.split(line)
        values.append(parsed[0] if parsed else line.strip('"'))
    return values


@contextmanager
def active_signing_keychain(identity: dict):
    keychain = identity["keychain"]
    password = identity["password"]
    original_keychains = user_keychains()
    run(["security", "unlock-keychain", "-p", password, str(keychain)])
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
        ]
    )
    run(["security", "list-keychains", "-d", "user", "-s", str(keychain), *original_keychains])
    try:
        yield keychain
    finally:
        run(["security", "list-keychains", "-d", "user", "-s", *original_keychains])


def sign_single_path(path: Path, identity: dict) -> None:
    keychain = identity["keychain"]
    with active_signing_keychain(identity):
        run(
            [
                "codesign",
                "--force",
                "--sign",
                CERT_CN,
                "--keychain",
                str(keychain),
                "--timestamp=none",
                str(path),
            ]
        )


def sign_bundle(app: Path, identity: dict) -> None:
    keychain = identity["keychain"]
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
                run(
                    [
                        "codesign",
                        "--force",
                        "--sign",
                        CERT_CN,
                        "--keychain",
                        str(keychain),
                        "--timestamp=none",
                        str(target),
                    ]
                )
        run(
            [
                "codesign",
                "--force",
                "--sign",
                CERT_CN,
                "--keychain",
                str(keychain),
                "--timestamp=none",
                str(app),
            ]
        )
    run(["codesign", "--verify", "--deep", "--strict", str(app)])


def make_icns(source: Path, output: Path) -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        iconset = Path(temp_dir) / "Cleaner.iconset"
        iconset.mkdir()
        image = Image.open(source).convert("RGBA")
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


def make_s_dragon_runner(
    source: Path,
    output: Path,
    *,
    frame_w: int,
    frame_h: int,
    frames: int,
) -> None:
    image = Image.open(source).convert("RGBA")
    pixels = image.load()
    for y in range(image.height):
        for x in range(image.width):
            r, g, b, alpha = pixels[x, y]
            if alpha < 20:
                pixels[x, y] = (r, g, b, 0)
    alpha_box = image.getchannel("A").point(lambda value: 255 if value > 80 else 0).getbbox()
    if alpha_box is None:
        raise SyncError(f"S dragon runner source is empty: {source}")
    image = image.crop(alpha_box)
    target_w = round(frame_w * 0.96)
    target_h = round(frame_h * 0.74)
    image = image.resize((target_w, target_h), Image.Resampling.LANCZOS)
    canvas = Image.new("RGBA", (frame_w, frame_h), (0, 0, 0, 0))
    canvas.alpha_composite(
        image,
        ((frame_w - target_w) // 2, (frame_h - target_h) // 2),
    )
    sheet = Image.new("RGBA", (frame_w * frames, frame_h), (0, 0, 0, 0))
    amplitude = frame_h * 0.075
    for index in range(frames):
        phase = 2 * math.pi * index / frames
        frame = Image.new("RGBA", (frame_w, frame_h), (0, 0, 0, 0))
        for x in range(frame_w):
            progress = x / max(1, frame_w - 1)
            shift = int(round(amplitude * math.sin(2 * math.pi * progress * 1.15 + phase)))
            column = canvas.crop((x, 0, x + 1, frame_h))
            frame.paste(column, (x, shift))
        sheet.alpha_composite(frame, (index * frame_w, 0))
    sheet.save(output)


def make_brand_assets(resources: Path, identity: dict) -> None:
    app_icon = ASSETS / "AppIcon-1024.png"
    icns = resources / "Cleaner.icns"
    make_icns(app_icon, icns)
    shutil.copy2(icns, resources / "mole.icns")

    logo = Image.open(app_icon).convert("RGBA").resize((940, 940), Image.Resampling.LANCZOS)
    logo.save(resources / "mole-logo.png")

    runner = ASSETS / "SDragonRunner.png"
    make_s_dragon_runner(
        runner,
        resources / "runner-mole.png",
        frame_w=178,
        frame_h=126,
        frames=6,
    )
    make_s_dragon_runner(
        runner,
        resources / "runner-static.png",
        frame_w=178,
        frame_h=126,
        frames=1,
    )
    make_s_dragon_runner(
        runner,
        resources / "runner-dragon.png",
        frame_w=360,
        frame_h=250,
        frames=10,
    )

    about_name = resources / "drgn.about.png"
    logo.save(about_name)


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
    was_utf16 = raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff")
    text = raw.decode("utf-16") if was_utf16 else raw.decode("utf-8")
    try:
        xml_text = text.replace('encoding="UTF-8"', 'encoding="UTF-16"')
        value = plistlib.loads(xml_text.encode("utf-16"))
        changed = {
            key: neutralize_localized_text(key, item)
            for key, item in value.items()
        }
        output = plistlib.dumps(changed, fmt=plistlib.FMT_XML, sort_keys=False)
        if was_utf16:
            output = output.decode("utf-8").replace(
                'encoding="UTF-8"', 'encoding="UTF-16"'
            ).encode("utf-16")
        path.write_bytes(output)
        return
    except Exception:
        pass
    pattern = re.compile(r'"((?:[^"\\]|\\.)*)"\s*=\s*"((?:[^"\\]|\\.)*)"\s*;')
    pairs = []
    for key, value in pattern.findall(text):
        key = json.loads(f'"{key}"')
        value = json.loads(f'"{value}"')
        pairs.append((key, neutralize_localized_text(key, value)))
    lines = [
        f"{json.dumps(key, ensure_ascii=False)} = {json.dumps(value, ensure_ascii=False)};"
        for key, value in pairs
    ]
    path.write_bytes(("\n".join(lines) + "\n").encode("utf-16"))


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
            path.write_text(text, encoding="utf-8")

    appfiles = resources / "appfiles.json"
    if appfiles.exists():
        data = json.loads(appfiles.read_text(encoding="utf-8"))

        def transform(value):
            if isinstance(value, dict):
                return {key: transform(item) for key, item in value.items()}
            if isinstance(value, list):
                return [transform(item) for item in value]
            if isinstance(value, str):
                value = value.replace("com.tw93.MoleApp", BUNDLE_ID)
                value = value.replace("com.tw93.moleapp", BUNDLE_ID_LOWER)
                if value == "Mole":
                    value = APP_NAME
                return value
            return value

        appfiles.write_text(
            json.dumps(transform(data), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )


def patch_helper(app: Path, identity: dict) -> None:
    launch_services = app / "Contents/Library/LaunchServices"
    old_helper = launch_services / "com.tw93.MoleApp.systemhelper"
    new_helper = launch_services / HELPER_ID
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
            if name == "__info_plist":
                value["CFBundleIdentifier"] = HELPER_ID
                value["CFBundleName"] = HELPER_ID
                value["SMAuthorizedClients"] = [
                    f'identifier "{BUNDLE_ID}" and certificate root = H"{identity["root_sha1"]}"'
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
    new_helper.write_bytes(data)

    replace_same_length(
        new_helper,
        [
            (b"com.tw93.MoleApp.systemhelper", b"com.lwh.CleanerX.systemhelper"),
            (b"com.tw93.moleapp.systemhelper", b"com.lwh.cleanerx.systemhelper"),
            (b"com_tw93_MoleApp_systemhelper", b"com_lwh_CleanerX_systemhelper"),
            (b"com.tw93.MoleApp", b"com.lwh.CleanerX"),
            (b"com.tw93.moleapp", b"com.lwh.cleanerx"),
            (b"com.tw93.Mole", b"com.lwh.clean"),
            (b"com.tw93.mole", b"com.lwh.clean"),
            (b"5EH69Y5X38", b"CLEANERDEV"),
        ],
        required=False,
    )


def patch_main_binary(app: Path) -> None:
    executable = app / "Contents/MacOS/Cleaner"
    if not executable.exists():
        source = app / "Contents/MacOS/Mole"
        if not source.exists():
            raise SyncError("main executable is missing")
        source.rename(executable)

    patterns = [
        {
            "name": "license_gate_licensed",
            "find": "0840805268e20079",
            "replace": "2800805268e20079",
        },
        {
            "name": "license_gate_licensed_refresh",
            "find": "e9179f1a09c10139",
            "replace": "2900805209c10139",
        },
        {
            "name": "license_gate_official",
            "find": "48008052e8c60139",
            "replace": "28008052e8c60139",
        },
        {
            "name": "license_gate_official_verdict",
            "find": "7f07007181030054",
            "replace": "3b00805281030054",
        },
        {
            "name": "license_status_setter",
            "find": "f85fbca9f65701a9f44f02a9fd7b03a9fdc30091ff4301d1f30300aa000080d2ac2d0094550000f0b5621b9108805ff8082140f9e90308aab07200f0109e45f9",
            "replace": "c0035fd6f65701a9f44f02a9fd7b03a9fdc30091ff4301d1f30300aa000080d2ac2d0094550000f0b5621b9108805ff8082140f9e90308aab07200f0109e45f9",
        },
        {
            "name": "x86_license_gate_licensed",
            "arch": "x86_64",
            "find": "0f944070488d3d18000000",
            "replace": "c6407001488d3d18000000",
        },
        {
            "name": "x86_license_gate_official",
            "arch": "x86_64",
            "find": "75644d8d665841c6457101",
            "replace": "90904d8d665841c6457101",
        },
        {
            "name": "x86_license_status_setter",
            "arch": "x86_64",
            "find": "554889e54157415641554154534883ec584889fb31ffe885cc0000",
            "replace": "c34889e54157415641554154534883ec584889fb31ffe885cc0000",
        },
        {
            "name": "settings_license_action_noop",
            "find": "c0ffff9000901f9141feffb0213004917235cc17",
            "replace": "c0ffff9000901f9141feffb021300491c0035fd6",
        },
        {
            "name": "onboarding_completed_default",
            "find": "020141b200008052610280d20100faf2030080d2a3b72394",
            "replace": "020141b220008052610280d20100faf2030080d2a3b72394",
        },
        {
            "name": "onboarding_completed_default_view",
            "find": "020141b200008052610280d20100faf2030080d214a32394",
            "replace": "020141b220008052610280d20100faf2030080d214a32394",
        },
        {
            "name": "onboarding_completed_default_view_2",
            "find": "020141b200008052610280d20100faf2030080d217c02194",
            "replace": "020141b220008052610280d20100faf2030080d217c02194",
        },
        {
            "name": "onboarding_completed_default_settings",
            "find": "020141b200008052030080d2cad21794",
            "replace": "020141b220008052030080d2cad21794",
        },
        {
            "name": "runner_renderer_not_template",
            "find": "e00318aa22008052643c2594",
            "replace": "e00318aa02008052643c2594",
        },
    ]
    patch_macho_patterns(executable, patterns)

    replace_same_length(
        executable,
        [
            (b"com.tw93.MoleApp.systemhelper", b"com.lwh.CleanerX.systemhelper"),
            (b"com.tw93.moleapp.systemhelper", b"com.lwh.cleanerx.systemhelper"),
            (b"com.tw93.MoleApp", b"com.lwh.CleanerX"),
            (b"com.tw93.moleapp", b"com.lwh.cleanerx"),
            (b"com.tw93.Mole", b"com.lwh.clean"),
            (b"com.tw93.mole", b"com.lwh.clean"),
            (b"https://mole.fit/appcast-preview.xml", b"http://127.0.0.1:47832/preview12.xml"),
            (b"https://mole.fit/api/checkout", b"http://127.0.0.1:47832/closed"),
            (b"https://mole.fit/purchase", b"http://127.0.0.1:47832/no"),
            (
                b"https://checkout.dodopayments.com/buy/pdt_0NeAQjL4YEqzkukadjRUT",
                b"http://127.0.0.1:47832/" + b"x" * 40,
            ),
        ],
        required=False,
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
        HELPER_ID: f'identifier "{HELPER_ID}" and certificate root = H"{identity["root_sha1"]}"'
    }
    info["SUFeedURL"] = feed_url
    info["SUPublicEDKey"] = (KEYS / "sparkle_ed25519.pub").read_text().strip()
    info["SUEnableAutomaticChecks"] = True
    info["SUAllowsAutomaticUpdates"] = False
    info["CleanerUpstreamVersion"] = upstream["version"]
    info["CleanerUpstreamBuild"] = str(upstream["build"])
    info["CleanerPatchRevision"] = str(PATCH_REVISION)
    info["CleanerSourceRevision"] = upstream.get("revision", "")
    info["CleanerBuildProfile"] = "release" if release else "local"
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


def upstream_metadata(app: Path) -> dict:
    info = read_plist(app / "Contents/Info.plist")
    if info.get("CFBundleIdentifier") != "com.tw93.MoleApp":
        raise SyncError("source app is not the official Mole GUI")
    signature = run(["codesign", "-dv", "--verbose=4", str(app)], check=False)
    signature_text = (signature.stderr or "") + (signature.stdout or "")
    if "TeamIdentifier=5EH69Y5X38" not in signature_text:
        raise SyncError("source app signature does not match the installed Mole team")
    return {
        "version": info["CFBundleShortVersionString"],
        "build": int(info["CFBundleVersion"]),
        "revision": info.get("MoleSourceRevision", ""),
    }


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
    if arch == "arm64":
        thin_app_to_arm64(temp_app)
    elif arch is not None:
        raise SyncError(f"unsupported release architecture: {arch}")
    patch_main_binary(temp_app)
    patch_main_plist(
        temp_app,
        identity,
        upstream,
        feed_url=feed_url,
        release=release,
    )
    patch_helper(temp_app, identity)
    brand_resources(temp_app / "Contents/Resources")
    make_brand_assets(temp_app / "Contents/Resources", identity)
    sign_bundle(temp_app, identity)
    return temp_app


def atomic_replace_dir(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    backup = destination.parent / f".{destination.name}.old"
    if backup.exists():
        shutil.rmtree(backup)
    if destination.exists():
        destination.rename(backup)
    source.rename(destination)
    if backup.exists():
        shutil.rmtree(backup)


def install_copy(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = destination.parent / f".{destination.name}.install"
    if staging.exists():
        shutil.rmtree(staging)
    run(["ditto", str(source), str(staging)])
    backup = destination.parent / f".{destination.name}.old"
    if backup.exists():
        shutil.rmtree(backup)
    if destination.exists():
        destination.rename(backup)
    staging.rename(destination)
    if backup.exists():
        shutil.rmtree(backup)


def prime_defaults() -> None:
    run(["defaults", "write", BUNDLE_ID, "onboardingCompleted", "-bool", "YES"], check=False)


def sign_zip(seed_file: Path, archive: Path) -> str:
    seed = base64.b64decode(seed_file.read_text().strip())
    key = Ed25519PrivateKey.from_private_bytes(seed)
    return base64.b64encode(key.sign(archive.read_bytes())).decode()


def make_appcast(
    version: str,
    build: int,
    archive_name: str,
    signature: str,
    size: int,
    *,
    feed_url: str = f"{FEED_BASE}/appcast.xml",
    download_url: str | None = None,
) -> str:
    published = format_datetime(datetime.now(timezone.utc), usegmt=True)
    archive_url = download_url or f"{FEED_BASE}/{archive_name}"
    return f"""<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <channel>
    <title>Cleaner Updates</title>
    <link>{feed_url}</link>
    <description>Cleaner updates</description>
    <language>zh_CN</language>
    <item>
      <title>Cleaner {version}</title>
      <sparkle:version>{build}</sparkle:version>
      <sparkle:shortVersionString>{version}</sparkle:shortVersionString>
      <sparkle:minimumSystemVersion>14.0</sparkle:minimumSystemVersion>
      <pubDate>{published}</pubDate>
      <enclosure url="{archive_url}" sparkle:edSignature="{signature}" length="{size}" type="application/octet-stream" />
    </item>
  </channel>
</rss>
"""


def build_once(*, install: bool = False) -> dict:
    with build_lock():
        return _build_once(install=install)


def _build_once(*, install: bool = False) -> dict:
    ensure_dirs()
    identity = current_identity()
    upstream = upstream_metadata(SOURCE_APP)
    log(
        f"building from Mole {upstream['version']} ({upstream['build']}), patch revision {PATCH_REVISION}"
    )
    temp_app = stage_app(identity, upstream)
    build_version = upstream["build"] * 1000 + PATCH_REVISION
    archive_name = f"Cleaner-{upstream['version']}-{build_version}.zip"
    archive_path = FEED / archive_name
    if archive_path.exists():
        archive_path.unlink()
    run(
        [
            "ditto",
            "-c",
            "-k",
            "--sequesterRsrc",
            "--keepParent",
            str(temp_app),
            str(archive_path),
        ]
    )
    signature = sign_zip(KEYS / "sparkle_ed25519.seed", archive_path)
    appcast = make_appcast(
        upstream["version"],
        build_version,
        archive_name,
        signature,
        archive_path.stat().st_size,
    )
    for feed_name in ("appcast.xml", "preview12.xml"):
        (FEED / feed_name).write_text(appcast, encoding="utf-8")
    atomic_replace_dir(temp_app, BUILD_APP)
    if install:
        install_copy(BUILD_APP, INSTALLED_APP)
        prime_defaults()
    state = {
        "version": upstream["version"],
        "upstream_build": upstream["build"],
        "build": build_version,
        "patch_revision": PATCH_REVISION,
        "archive": archive_name,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    (STATE / "state.json").write_text(json.dumps(state, indent=2) + "\n")
    log(f"feed ready: {archive_name}")
    return state


def needs_rebuild() -> bool:
    try:
        upstream = upstream_metadata(SOURCE_APP)
        state = json.loads((STATE / "state.json").read_text())
        return (
            state.get("version") != upstream["version"]
            or state.get("upstream_build") != upstream["build"]
            or state.get("patch_revision") != PATCH_REVISION
            or not (FEED / "appcast.xml").exists()
        )
    except Exception:
        return True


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
    path.write_text(USE_INSTRUCTIONS, encoding="utf-8")


def release_notes(version: str, build: int, upstream: dict) -> str:
    return "\n".join(
        [
            f"Cleaner {version} (build {build})",
            f"基于 Mole {upstream['version']} ({upstream['build']}) 构建。",
            "",
            "首次安装请下载 DMG，把 Cleaner.app 拖到 Applications。",
            "本版本使用本机自签证书，没有 Apple Developer ID 公证；",
            "首次打开若被系统拦截，请在“系统设置 → 隐私与安全性”选择“仍要打开”，",
            "或执行 xattr -dr com.apple.quarantine /Applications/Cleaner.app。",
            "",
            "后续版本通过应用内 Sparkle 更新。",
        ]
    )


def verify_public_feed(expected_build: int) -> None:
    last_error = ""
    for _ in range(18):
        result = run(["curl", "-fsSL", PUBLIC_FEED_URL], check=False)
        if result.returncode == 0:
            try:
                root = ET.fromstring(result.stdout)
                version = root.findtext(
                    ".//{http://www.andymatuschak.org/xml-namespaces/sparkle}version"
                )
                if version == str(expected_build):
                    return
                last_error = f"public feed has build {version}, expected {expected_build}"
            except Exception as exc:
                last_error = str(exc)
        else:
            last_error = (result.stderr or result.stdout or "").strip()
        time.sleep(5)
    raise SyncError(f"public feed verification failed: {last_error}")


def create_release_dmg(app: Path, dmg_root: Path, dmg_path: Path) -> None:
    if dmg_root.exists():
        shutil.rmtree(dmg_root)
    dmg_root.mkdir(parents=True)
    run(["ditto", str(app), str(dmg_root / "Cleaner.app")])
    (dmg_root / "Applications").symlink_to("/Applications")
    write_use_instructions(dmg_root / "使用说明.txt")
    if dmg_path.exists():
        dmg_path.unlink()
    run(
        [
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
        version = upstream["version"]
        build_version = upstream["build"] * 1000 + PATCH_REVISION
        tag = tag or f"v{version}-cleaner.{PATCH_REVISION}"
        if RELEASE.exists():
            shutil.rmtree(RELEASE)
        artifacts = RELEASE / "artifacts"
        artifacts.mkdir(parents=True)
        log(f"building arm64 release {tag} from Mole {version} ({upstream['build']})")
        app = stage_app(
            identity,
            upstream,
            arch="arm64",
            feed_url=PUBLIC_FEED_URL,
            release=True,
            staging_root=RELEASE / "staging",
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
        appcast_path.write_text(
            make_appcast(
                version,
                build_version,
                zip_name,
                signature,
                zip_path.stat().st_size,
                feed_url=PUBLIC_FEED_URL,
                download_url=download_url,
            ),
            encoding="utf-8",
        )
        create_release_dmg(app, RELEASE / "dmg-root", dmg_path)
        sign_single_path(dmg_path, identity)
        notes = release_notes(version, build_version, upstream)
        state = {
            "tag": tag,
            "version": version,
            "upstream_build": upstream["build"],
            "build": build_version,
            "patch_revision": PATCH_REVISION,
            "architecture": "arm64",
            "feed_url": PUBLIC_FEED_URL,
            "dmg": str(dmg_path),
            "zip": str(zip_path),
            "appcast": str(appcast_path),
            "uploaded": False,
        }
        if upload:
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
            ]
            if prerelease:
                args.append("--prerelease")
            if draft:
                args.append("--draft")
            elif not prerelease:
                args.append("--latest")
            result = run(args)
            state["uploaded"] = True
            state["release_url"] = (result.stdout or "").strip()
            log(f"published {tag}: {state['release_url']}")
            if not prerelease and not draft:
                verify_public_feed(build_version)
        atomic_replace_dir(app, RELEASE / "Cleaner.app")
        (RELEASE / "release.json").write_text(
            json.dumps(state, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return state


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
    server.serve_forever()


def daemon(interval: int) -> None:
    ensure_dirs()
    if needs_rebuild():
        try:
            build_once(install=False)
        except Exception as exc:
            log(f"initial sync failed: {exc}")
    handler = lambda *args, **kwargs: FeedHandler(
        *args, directory=str(FEED), **kwargs
    )
    server = ThreadingHTTPServer(("127.0.0.1", FEED_PORT), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    log(f"serving {FEED} at {FEED_BASE}")
    try:
        while True:
            if needs_rebuild():
                try:
                    build_once(install=False)
                except Exception as exc:
                    log(f"sync failed, keeping previous feed: {exc}")
            time.sleep(interval)
    except KeyboardInterrupt:
        log("sync daemon stopped")
        server.shutdown()


def install_launch_agent() -> Path:
    agent_dir = Path.home() / "Library/LaunchAgents"
    agent_dir.mkdir(parents=True, exist_ok=True)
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


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("setup")
    build = sub.add_parser("build")
    build.add_argument("--install", action="store_true")
    daemon_parser = sub.add_parser("daemon")
    daemon_parser.add_argument("--interval", type=int, default=20)
    sub.add_parser("install-agent")
    release_parser = sub.add_parser("release")
    release_parser.add_argument("--tag")
    release_parser.add_argument("--build-only", action="store_true")
    release_parser.add_argument("--prerelease", action="store_true")
    release_parser.add_argument("--draft", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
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
    if args.command == "release":
        state = release_once(
            tag=args.tag,
            upload=not args.build_only,
            prerelease=args.prerelease,
            draft=args.draft,
        )
        log(json.dumps(state, ensure_ascii=False, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
