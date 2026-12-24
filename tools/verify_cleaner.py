#!/usr/bin/env python3
from __future__ import annotations

import base64
import os
import plistlib
import subprocess
from pathlib import Path
from xml.etree import ElementTree

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from PIL import Image


APP = Path("/Applications/Cleaner.app")
MOLE = Path("/Applications/Mole.app")
STATE = Path.home() / "Library/Application Support/CleanerSync"
FEED = STATE / "feed"
KEYS = STATE / "keys"


def run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, text=True, capture_output=True)


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {message}")
    print(f"ok: {message}")


def main() -> int:
    check(APP.exists(), "Cleaner.app exists")
    check(MOLE.exists(), "original Mole.app exists")
    check(
        run(["codesign", "--verify", "--deep", "--strict", str(APP)]).returncode == 0,
        "Cleaner.app signature is valid",
    )
    check(
        run(["codesign", "--verify", "--deep", "--strict", str(MOLE)]).returncode == 0,
        "original Mole.app signature is unchanged",
    )

    info = plistlib.loads((APP / "Contents/Info.plist").read_bytes())
    check(info["CFBundleIdentifier"] == "com.lwh.CleanerX", "Cleaner Bundle ID")
    check(info["CFBundleName"] == "Cleaner", "Cleaner display name")
    check(str(info["CFBundleVersion"]).isdigit(), "Cleaner patch build")
    profile = info.get("CleanerBuildProfile", "local")
    if profile == "release":
        check(
            info["SUFeedURL"]
            == "https://github.com/aaa150010/cleaner/releases/latest/download/appcast.xml",
            "public Sparkle feed",
        )
    else:
        check(info["SUFeedURL"] == "http://127.0.0.1:47832/appcast.xml", "local Sparkle feed")
    check(info["SUPublicEDKey"] == (KEYS / "sparkle_ed25519.pub").read_text().strip(), "Sparkle public key")
    check(
        "com.lwh.CleanerX.systemhelper" in info["SMPrivilegedExecutables"],
        "Cleaner helper requirement",
    )
    icon = APP / "Contents/Resources/Cleaner.icns"
    check(icon.is_file(), "Cleaner icon is present")
    with Image.open(icon) as image:
        check(
            image.convert("RGBA").getchannel("A").getextrema()[0] == 255,
            "Cleaner icon has no transparent padding",
        )

    main_binary = (APP / "Contents/MacOS/Cleaner").read_bytes()
    check(b"com.tw93.MoleApp" not in main_binary, "old bundle ID removed from main binary")
    check(b"com.tw93.moleapp" not in main_binary, "old lowercase bundle ID removed")
    check(b"https://mole.fit/api/checkout" not in main_binary, "checkout URL removed")
    check(b"https://checkout.dodopayments.com" not in main_binary, "Dodo checkout URL removed")

    helper = APP / "Contents/Library/LaunchServices/com.lwh.CleanerX.systemhelper"
    check(helper.exists(), "renamed helper exists")
    helper_requirement = run(["codesign", "-d", "-r-", str(helper)])
    check(
        "certificate root" in (helper_requirement.stdout + helper_requirement.stderr),
        "helper has self-signed designated requirement",
    )

    appcast_path = (
        STATE / "release/artifacts/appcast.xml" if profile == "release" else FEED / "appcast.xml"
    )
    appcast = ElementTree.parse(appcast_path)
    version = appcast.findtext(".//sparkle:version", namespaces={"sparkle": "http://www.andymatuschak.org/xml-namespaces/sparkle"})
    check(version == str(info["CFBundleVersion"]), "appcast build matches installed app")
    enclosure = appcast.find(".//enclosure")
    archive_name = Path(enclosure.attrib["url"]).name
    archive = (
        STATE / "release/artifacts" / archive_name
        if profile == "release"
        else FEED / archive_name
    )
    signature = enclosure.attrib["{http://www.andymatuschak.org/xml-namespaces/sparkle}edSignature"]
    seed = base64.b64decode((KEYS / "sparkle_ed25519.seed").read_text().strip())
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    private_key.public_key().verify(base64.b64decode(signature), archive.read_bytes())
    check(True, "Sparkle archive Ed25519 signature verifies")
    check(int(enclosure.attrib["length"]) == archive.stat().st_size, "appcast archive length")

    check(
        run(["launchctl", "print", f"gui/{os.getuid()}/com.lwh.CleanerX.Sync"]).returncode == 0,
        "Cleaner sync LaunchAgent is loaded",
    )
    print("all checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
