from __future__ import annotations

import hashlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cleaner import macho, patches
from cleaner.errors import SyncError


class PatchMatchingTests(unittest.TestCase):
    def test_masked_match_ignores_wildcards_and_reports_context(self):
        blob = b"\x00\x00\x00\x00\x11\x22\x33\x44\x00\x00\x00\x00"
        value = b"\x11\x22\x00\x44"
        mask = b"\xff\xff\x00\xff"
        matches = patches.find_matches_in_blob(
            blob,
            value,
            mask,
            arch="arm64",
            vm_address=0x1000,
            file_offset=0x100,
            context_bytes=4,
        )
        self.assertEqual(len(matches), 1)
        match = matches[0]
        self.assertEqual(match.vm_address, 0x1004)
        self.assertEqual(match.file_offset, 0x104)
        self.assertFalse(match.exact)
        self.assertTrue(match.masked)
        self.assertEqual(match.context_hex, blob.hex())

    def test_arm64_requires_alignment_while_x86_scans_bytes(self):
        blob = b"\x00\x11\x22\x33\x44"
        arm = patches.find_matches_in_blob(blob, b"\x11\x22", arch="arm64")
        x86 = patches.find_matches_in_blob(blob, b"\x11\x22", arch="x86_64")
        self.assertEqual(arm, [])
        self.assertEqual(len(x86), 1)
        self.assertEqual(x86[0].file_offset, 1)

    def test_empty_or_mismatched_match_is_rejected(self):
        with self.assertRaises(SyncError):
            patches.find_matches_in_blob(b"", b"", arch="arm64")
        with self.assertRaises(SyncError):
            patches.find_matches_in_blob(b"\x01", b"\x01\x02", b"\xff", arch="arm64")


class PatchSpecValidationTests(unittest.TestCase):
    def _spec(self, *, mask=b"\xff\xff", edits=None):
        return patches.PatchSpec(
            name="example",
            arch="arm64",
            description="example",
            value=b"\x01\x02",
            mask=mask,
            edits=tuple(
                edits
                or [patches.PatchEdit(0, b"\x01", b"\x09", b"\xff")]
            ),
        )

    def test_valid_spec_and_legacy_copy(self):
        spec = self._spec()
        patches.validate_spec(spec)
        patterns = patches.legacy_patterns()
        patterns[0]["find"] = "00"
        self.assertNotEqual(patterns, patches.LEGACY_PATTERNS)
        self.assertEqual(len(patches.PATCH_SPECS), 12)

    def test_edit_must_not_touch_wildcard_or_extend_past_match(self):
        with self.assertRaises(SyncError):
            patches.validate_spec(
                self._spec(
                    mask=b"\xff\x00",
                    edits=[patches.PatchEdit(1, b"\x02", b"\x03", b"\xff")],
                )
            )
        with self.assertRaises(SyncError):
            patches.validate_spec(
                self._spec(
                    edits=[patches.PatchEdit(2, b"\x02", b"\x03", b"\xff")]
                )
            )

    def test_overlapping_edits_and_duplicate_names_are_rejected(self):
        with self.assertRaises(SyncError):
            patches.validate_spec(
                self._spec(
                    edits=[
                        patches.PatchEdit(0, b"\x01\x02", b"\x03\x04", b"\xff\xff"),
                        patches.PatchEdit(1, b"\x02", b"\x05", b"\xff"),
                    ]
                )
            )
        with self.assertRaises(SyncError):
            patches.validate_specs([self._spec(), self._spec()])

    def test_value_mask_length_and_empty_edits_are_rejected(self):
        with self.assertRaises(SyncError):
            patches.validate_spec(self._spec(mask=b"\xff"))
        with self.assertRaises(SyncError):
            patches.validate_spec(
                patches.PatchSpec(
                    name="empty-edits",
                    arch="arm64",
                    description="",
                    value=b"\x01\x02",
                    mask=b"\xff\xff",
                    edits=(),
                )
            )

    def test_build_specs_derives_instruction_edits(self):
        specs = patches.build_patch_specs(
            [{"name": "custom", "find": "01020304", "replace": "01020305"}],
            descriptions={"custom": "custom edit"},
            overrides={},
        )
        self.assertEqual(len(specs), 1)
        self.assertEqual(specs[0].edits[0].offset, 0)
        self.assertEqual(specs[0].edits[0].replace, b"\x01\x02\x03\x05")
        self.assertEqual(specs[0].description, "custom edit")


class PatchApplyTests(unittest.TestCase):
    def _synthetic_file(self, base: Path) -> tuple[Path, bytes]:
        data = b"\x00" * 8 + b"\x10\x20\x30\x40" + b"\x00" * 8
        target = base / "synthetic-bin"
        target.write_bytes(data)
        return target, data

    def _section(self, size: int) -> macho.TextSection:
        return macho.TextSection(
            arch="arm64",
            name="__text",
            vm_address=0x1000,
            file_offset=0,
            size=size,
        )

    def _spec(self) -> patches.PatchSpec:
        return patches.PatchSpec(
            name="synthetic",
            arch="arm64",
            description="synthetic",
            value=b"\x10\x20\x30\x40",
            mask=b"\xff" * 4,
            edits=(
                patches.PatchEdit(
                    0, b"\x10\x20\x30\x40", b"\x90\x90\x90\x90", b"\xff" * 4
                ),
            ),
        )

    def test_apply_specs_and_residual_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            target, _ = self._synthetic_file(Path(tmp))
            section = self._section(target.stat().st_size)
            spec = self._spec()
            with mock.patch.object(
                patches, "_sections_for", return_value=[section]
            ):
                labels = patches.apply_specs(
                    target, arches=("arm64",), specs=(spec,)
                )
                self.assertEqual(labels, ["arm64:syntheticx1"])
                patches.verify_residual(
                    target, arches=("arm64",), specs=(spec,)
                )
                with self.assertRaises(SyncError):
                    patches.verify_specs(
                        target, arches=("arm64",), specs=(spec,)
                    )

    def test_overlapping_spec_edits_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target, _ = self._synthetic_file(Path(tmp))
            section = self._section(target.stat().st_size)
            first = self._spec()
            second = patches.PatchSpec(
                name="synthetic-2",
                arch="arm64",
                description="synthetic",
                value=b"\x10\x20\x30\x40",
                mask=b"\xff" * 4,
                edits=(
                    patches.PatchEdit(1, b"\x20", b"\x91", b"\xff"),
                ),
            )
            with mock.patch.object(
                patches, "_sections_for", return_value=[section]
            ):
                with self.assertRaises(SyncError):
                    patches.apply_specs(
                        target,
                        arches=("arm64",),
                        specs=(first, second),
                    )

    def test_audit_reports_missing_and_mismatched_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            target, _ = self._synthetic_file(Path(tmp))
            section = self._section(target.stat().st_size)
            spec = self._spec()
            with mock.patch.object(
                patches, "_sections_for", return_value=[section]
            ):
                report = patches.audit_specs(
                    target, arches=("arm64",), specs=(spec,), context_bytes=4
                )
            self.assertTrue(report["ok"])
            self.assertEqual(report["specs"][0]["match_count"], 1)
            self.assertTrue(report["specs"][0]["matches"][0]["context_hex"])


class CurrentMolePatchTests(unittest.TestCase):
    MOLE = Path("/Applications/Mole.app/Contents/MacOS/Mole")

    @staticmethod
    def _apply_legacy(path: Path, arch: str) -> None:
        data = bytearray(path.read_bytes())
        sections = [
            section
            for section in macho.iter_text_sections(path)
            if section.arch == arch
        ]
        for pattern in patches.LEGACY_PATTERNS:
            if pattern.get("arch", "arm64") != arch:
                continue
            needle = bytes.fromhex(pattern["find"])
            replacement = bytes.fromhex(pattern["replace"])
            expected = int(pattern.get("count", 1))
            locations = []
            for section in sections:
                blob = bytes(
                    data[section.file_offset : section.file_offset + section.size]
                )
                position = 0
                while True:
                    position = blob.find(needle, position)
                    if position < 0:
                        break
                    locations.append(section.file_offset + position)
                    position += 1
            if len(locations) != expected:
                raise AssertionError(
                    f"{arch}:{pattern['name']} expected {expected}, found {len(locations)}"
                )
            for location in locations:
                data[location : location + len(needle)] = replacement
        path.write_bytes(bytes(data))

    def test_current_mole_audit_and_byte_equivalence(self):
        if not self.MOLE.is_file():
            self.skipTest("Mole is not installed")
        report = patches.audit_specs(
            self.MOLE, arches=("arm64", "x86_64"), context_bytes=8
        )
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(len(report["specs"]), 12)
        self.assertEqual(
            sum(spec["match_count"] for spec in report["specs"]), 14
        )
        self.assertFalse(
            next(
                spec
                for spec in patches.PATCH_SPECS
                if spec.name == "license_gate_official_verdict"
            ).address_sensitive
        )
        self.assertTrue(
            next(
                spec
                for spec in patches.PATCH_SPECS
                if spec.name == "license_status_setter"
            ).address_sensitive
        )
        if not shutil.which("lipo"):
            self.skipTest("lipo is not available")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for arch in ("arm64", "x86_64"):
                thin = base / f"Mole-{arch}"
                legacy = base / f"legacy-{arch}"
                modern = base / f"modern-{arch}"
                subprocess.run(
                    [
                        "lipo",
                        str(self.MOLE),
                        "-thin",
                        arch,
                        "-output",
                        str(thin),
                    ],
                    check=True,
                    capture_output=True,
                )
                shutil.copy2(thin, legacy)
                shutil.copy2(thin, modern)
                self._apply_legacy(legacy, arch)
                patches.apply_specs(modern, arches=(arch,))
                self.assertEqual(legacy.read_bytes(), modern.read_bytes())
                self.assertEqual(
                    hashlib.sha256(legacy.read_bytes()).digest(),
                    hashlib.sha256(modern.read_bytes()).digest(),
                )


if __name__ == "__main__":
    unittest.main()
