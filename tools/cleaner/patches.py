from __future__ import annotations

import copy
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

from macholib.MachO import MachO

from . import macho
from .errors import SyncError


DEFAULT_VERIFIED_UPSTREAM = {"version": "1.26.2", "build": 450}
SUPPORTED_ARCHES = ("arm64", "x86_64")

LEGACY_PATTERNS = [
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
        "find": "f85fbca9f65701a9f44f02a9fd7b03a9fdc30091ff4301d1f30300aa000080d2e42e0094",
        "replace": "c0035fd6f65701a9f44f02a9fd7b03a9fdc30091ff4301d1f30300aa000080d2e42e0094",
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
        "find": "554889e54157415641554154534883ec584889fb31ffe885d10000",
        "replace": "c34889e54157415641554154534883ec584889fb31ffe885d10000",
    },
    {
        "name": "settings_license_action_noop",
        "find": "a0fffff000901791e1fdfff021603291a0a4ca17",
        "replace": "a0fffff000901791e1fdfff021603291c0035fd6",
    },
    {
        "name": "onboarding_completed_defaults",
        "find": "08c10d91088100d1020141b200008052610280d20100faf2030080d2",
        "replace": "08c10d91088100d1020141b220008052610280d20100faf2030080d2",
        "count": 3,
    },
    {
        "name": "onboarding_completed_default_settings",
        "find": "08c10d91088100d161027fb2020141b200008052030080d2",
        "replace": "08c10d91088100d161027fb2020141b220008052030080d2",
    },
    {
        "name": "runner_renderer_not_template",
        "find": "e0031aaa2200805256d72694",
        "replace": "e0031aaa0200805256d72694",
    },
]


PATCH_DESCRIPTIONS = {
    "license_gate_licensed": "LicenseGate.licensed 状态写为 true",
    "license_gate_licensed_refresh": "许可证刷新后保持 licensed=true",
    "license_gate_official": "官方构建标记写为通过",
    "license_gate_official_verdict": "官方构建判定分支始终通过",
    "license_status_setter": "停用 LicenseManager 状态写入入口",
    "x86_license_gate_licensed": "x86_64 LicenseGate.licensed 状态写为 true",
    "x86_license_gate_official": "x86_64 官方构建标记写为通过",
    "x86_license_status_setter": "x86_64 停用 LicenseManager 状态写入入口",
    "settings_license_action_noop": "设置页许可证操作直接返回",
    "onboarding_completed_defaults": "三处首次引导完成状态默认值设为 true",
    "onboarding_completed_default_settings": "设置页首次引导完成状态默认值设为 true",
    "runner_renderer_not_template": "菜单栏 runner 使用非模板渲染",
}


ADDRESS_SENSITIVE_NAMES = {
    "license_status_setter",
    "settings_license_action_noop",
    "onboarding_completed_defaults",
    "onboarding_completed_default_settings",
    "x86_license_gate_official",
    "x86_license_status_setter",
}


_MASK_OVERRIDES = {
    "license_gate_official_verdict": {
        "value": (
            "d95a40f9d56a49a9d34240f9d73a40f9"
            "7f0700718103005428008052"
        ),
        "mask": (
            "ffffffffffffffffffffffffffffffffffffffff"
            "1f0000ffffffffff"
        ),
        "edits": ((16, "7f070071", "3b008052"),),
        "address_sensitive": False,
    },
    "license_status_setter": {
        "value": (
            "f85fbca9f65701a9f44f02a9fd7b03a9fdc30091ff4301d1"
            "f30300aa000080d2e42e009475000090b5520591"
        ),
        "mask": (
            "ffffffffffffffffffffffffffffffffffffffffffffffff"
            "ffffffffffffffff000000fc1f00009fffffffff"
        ),
        "edits": ((0, "f85fbca9", "c0035fd6"),),
        "address_sensitive": True,
    },
    "settings_license_action_noop": {
        "value": "a0fffff000901791e1fdfff021603291a0a4ca17",
        "mask": "1f00009fffffffff1f00009fffffffffffffffff",
        "edits": ((16, "a0a4ca17", "c0035fd6"),),
        "address_sensitive": True,
    },
    "runner_renderer_not_template": {
        "value": "e0031aaa2200805256d72694e0031baa",
        "mask": "ffffffffffffffff000000fcffffffff",
        "edits": ((4, "22008052", "02008052"),),
        "address_sensitive": False,
    },
    "x86_license_gate_licensed": {
        "value": "0f944070488d3d18000000",
        "mask": "ffffffffffffff00000000",
        "edits": ((0, "0f944070", "c6407001"),),
        "address_sensitive": False,
    },
}


@dataclass(frozen=True)
class PatchEdit:
    offset: int
    value: bytes
    replace: bytes
    mask: bytes


@dataclass(frozen=True)
class PatchSpec:
    name: str
    arch: str
    description: str
    value: bytes
    mask: bytes
    edits: tuple[PatchEdit, ...]
    expected_count: int = 1
    verified_upstream: dict[str, Any] = field(
        default_factory=lambda: dict(DEFAULT_VERIFIED_UPSTREAM)
    )
    address_sensitive: bool = False


@dataclass(frozen=True)
class MatchResult:
    name: str
    arch: str
    description: str
    expected_count: int
    vm_address: int
    file_offset: int
    section: str
    exact: bool
    masked: bool
    address_sensitive: bool
    context_hex: str = ""


def legacy_patterns() -> list[dict[str, Any]]:
    return copy.deepcopy(LEGACY_PATTERNS)


def _hex_bytes(value: str | bytes) -> bytes:
    if isinstance(value, bytes):
        return value
    return bytes.fromhex(value)


def _edit_from_tuple(item: tuple[int, str, str]) -> PatchEdit:
    offset, value, replace = item
    value_bytes = _hex_bytes(value)
    replace_bytes = _hex_bytes(replace)
    if len(value_bytes) != len(replace_bytes):
        raise SyncError("patch edit value/replace length mismatch")
    return PatchEdit(
        offset=offset,
        value=value_bytes,
        replace=replace_bytes,
        mask=b"\xff" * len(value_bytes),
    )


def _diff_edits(arch: str, value: bytes, replace: bytes) -> tuple[PatchEdit, ...]:
    if len(value) != len(replace):
        raise SyncError("patch find/replace length mismatch")
    if arch == "arm64":
        if len(value) % 4:
            raise SyncError("arm64 patch pattern must be 4-byte aligned")
        edits = []
        for offset in range(0, len(value), 4):
            old_word = value[offset : offset + 4]
            new_word = replace[offset : offset + 4]
            if old_word != new_word:
                edits.append(
                    PatchEdit(
                        offset=offset,
                        value=old_word,
                        replace=new_word,
                        mask=b"\xff" * 4,
                    )
                )
        return tuple(edits)
    edits = []
    offset = 0
    while offset < len(value):
        if value[offset] == replace[offset]:
            offset += 1
            continue
        start = offset
        while offset < len(value) and value[offset] != replace[offset]:
            offset += 1
        edits.append(
            PatchEdit(
                offset=start,
                value=value[start:offset],
                replace=replace[start:offset],
                mask=b"\xff" * (offset - start),
            )
        )
    return tuple(edits)


def build_patch_specs(
    patterns: Sequence[dict[str, Any]] | None = None,
    *,
    descriptions: dict[str, str] | None = None,
    overrides: dict[str, dict[str, Any]] | None = None,
) -> tuple[PatchSpec, ...]:
    source = LEGACY_PATTERNS if patterns is None else patterns
    descriptions = PATCH_DESCRIPTIONS if descriptions is None else descriptions
    overrides = _MASK_OVERRIDES if overrides is None else overrides
    specs: list[PatchSpec] = []
    for raw in source:
        name = str(raw["name"])
        arch = str(raw.get("arch", "arm64"))
        override = overrides.get(name)
        if override is not None:
            value = _hex_bytes(override["value"])
            mask = _hex_bytes(override["mask"])
            edits = tuple(_edit_from_tuple(item) for item in override["edits"])
            address_sensitive = bool(override.get("address_sensitive", False))
        else:
            value = _hex_bytes(raw["find"])
            replacement = _hex_bytes(raw["replace"])
            mask = b"\xff" * len(value)
            edits = _diff_edits(arch, value, replacement)
            address_sensitive = name in ADDRESS_SENSITIVE_NAMES
        spec = PatchSpec(
            name=name,
            arch=arch,
            description=descriptions.get(name, name),
            value=value,
            mask=mask,
            edits=edits,
            expected_count=int(raw.get("count", 1)),
            verified_upstream=dict(
                raw.get("verified_upstream", DEFAULT_VERIFIED_UPSTREAM)
            ),
            address_sensitive=address_sensitive,
        )
        validate_spec(spec)
        specs.append(spec)
    validate_specs(specs)
    return tuple(specs)


def validate_spec(spec: PatchSpec) -> None:
    if not spec.name:
        raise SyncError("patch spec name is required")
    if spec.arch not in SUPPORTED_ARCHES:
        raise SyncError(f"unsupported patch architecture: {spec.arch}")
    if spec.expected_count < 1:
        raise SyncError(f"{spec.name}: expected_count must be positive")
    if not spec.value:
        raise SyncError(f"{spec.name}: empty match value")
    if len(spec.value) != len(spec.mask):
        raise SyncError(f"{spec.name}: value/mask length mismatch")
    if not any(spec.mask):
        raise SyncError(f"{spec.name}: match mask cannot be all wildcards")
    if not spec.edits:
        raise SyncError(f"{spec.name}: at least one edit is required")
    occupied: list[tuple[int, int]] = []
    for edit in spec.edits:
        if edit.offset < 0:
            raise SyncError(f"{spec.name}: negative edit offset")
        if len(edit.value) != len(edit.replace) or len(edit.value) != len(edit.mask):
            raise SyncError(f"{spec.name}: edit value/replace/mask length mismatch")
        if not edit.value:
            raise SyncError(f"{spec.name}: empty edit")
        end = edit.offset + len(edit.value)
        if end > len(spec.value):
            raise SyncError(f"{spec.name}: edit extends past match value")
        if any(byte != 0xFF for byte in edit.mask):
            raise SyncError(f"{spec.name}: edits must be exact")
        if any(byte != 0xFF for byte in spec.mask[edit.offset:end]):
            raise SyncError(f"{spec.name}: edit overlaps a wildcard match byte")
        if spec.value[edit.offset:end] != edit.value:
            raise SyncError(f"{spec.name}: edit value does not match pattern")
        if edit.value == edit.replace:
            raise SyncError(f"{spec.name}: edit does not change any byte")
        for previous_start, previous_end in occupied:
            if edit.offset < previous_end and previous_start < end:
                raise SyncError(f"{spec.name}: overlapping edits")
        occupied.append((edit.offset, end))


def validate_specs(specs: Sequence[PatchSpec]) -> None:
    seen: set[str] = set()
    for spec in specs:
        validate_spec(spec)
        if spec.name in seen:
            raise SyncError(f"duplicate patch name: {spec.name}")
        seen.add(spec.name)


def _selected_arches(
    specs: Sequence[PatchSpec], arches: Iterable[str] | None
) -> tuple[str, ...]:
    if arches is None:
        requested = {spec.arch for spec in specs}
        return tuple(arch for arch in SUPPORTED_ARCHES if arch in requested)
    requested = tuple(arches)
    unsupported = [arch for arch in requested if arch not in SUPPORTED_ARCHES]
    if unsupported:
        raise SyncError(f"unsupported architecture(s): {unsupported}")
    return requested


def _matches_in_blob(
    blob: bytes,
    spec: PatchSpec,
    *,
    vm_address: int,
    file_offset: int,
    section: str,
    context_bytes: int = 0,
) -> list[MatchResult]:
    if len(blob) < len(spec.value):
        return []
    step = 4 if spec.arch == "arm64" else 1
    results: list[MatchResult] = []
    for index in _candidate_indices(blob, spec.value, spec.mask, step):
        if not all(
            (blob[index + offset] & spec.mask[offset])
            == (spec.value[offset] & spec.mask[offset])
            for offset in range(len(spec.value))
        ):
            continue
        raw = blob[index : index + len(spec.value)]
        context_start = max(0, index - context_bytes)
        context_end = min(len(blob), index + len(spec.value) + context_bytes)
        results.append(
            MatchResult(
                name=spec.name,
                arch=spec.arch,
                description=spec.description,
                expected_count=spec.expected_count,
                vm_address=vm_address + index,
                file_offset=file_offset + index,
                section=section,
                exact=raw == spec.value,
                masked=any(byte != 0xFF for byte in spec.mask),
                address_sensitive=spec.address_sensitive,
                context_hex=blob[context_start:context_end].hex(),
            )
        )
    return results


def _candidate_indices(
    blob: bytes, value: bytes, mask: bytes, step: int
) -> list[int] | range:
    """Use the longest exact byte run as a C-speed prefilter."""
    best_start = 0
    best_length = 0
    run_start: int | None = None
    for offset, mask_byte in enumerate(mask):
        if mask_byte == 0xFF:
            if run_start is None:
                run_start = offset
            length = offset - run_start + 1
            if length > best_length:
                best_start = run_start
                best_length = length
        else:
            run_start = None
    if best_length < 2:
        return range(0, max(0, len(blob) - len(value) + 1), step)
    needle = value[best_start : best_start + best_length]
    candidates: set[int] = set()
    position = 0
    limit = len(blob) - len(value)
    while True:
        hit = blob.find(needle, position)
        if hit < 0:
            break
        candidate = hit - best_start
        if 0 <= candidate <= limit and (step == 1 or candidate % step == 0):
            candidates.add(candidate)
        position = hit + 1
    return sorted(candidates)


def find_matches_in_blob(
    blob: bytes,
    value: bytes | str,
    mask: bytes | str | None = None,
    *,
    arch: str = "arm64",
    vm_address: int = 0,
    file_offset: int = 0,
    section: str = "__text",
    context_bytes: int = 0,
    name: str = "pattern",
    description: str = "",
    expected_count: int = 1,
    address_sensitive: bool = False,
) -> list[MatchResult]:
    value_bytes = _hex_bytes(value)
    mask_bytes = b"\xff" * len(value_bytes) if mask is None else _hex_bytes(mask)
    spec = PatchSpec(
        name=name,
        arch=arch,
        description=description,
        value=value_bytes,
        mask=mask_bytes,
        edits=(PatchEdit(0, value_bytes, value_bytes, mask_bytes),),
        expected_count=expected_count,
        address_sensitive=address_sensitive,
    )
    if len(value_bytes) != len(mask_bytes):
        raise SyncError("match value/mask length mismatch")
    if arch not in SUPPORTED_ARCHES:
        raise SyncError(f"unsupported patch architecture: {arch}")
    if not value_bytes:
        raise SyncError("match value must not be empty")
    step = 4 if arch == "arm64" else 1
    results = []
    for index in _candidate_indices(blob, value_bytes, mask_bytes, step):
        if not all(
            (blob[index + offset] & mask_bytes[offset])
            == (value_bytes[offset] & mask_bytes[offset])
            for offset in range(len(value_bytes))
        ):
            continue
        raw = blob[index : index + len(value_bytes)]
        context_start = max(0, index - context_bytes)
        context_end = min(len(blob), index + len(value_bytes) + context_bytes)
        results.append(
            MatchResult(
                name=name,
                arch=arch,
                description=description,
                expected_count=expected_count,
                vm_address=vm_address + index,
                file_offset=file_offset + index,
                section=section,
                exact=raw == value_bytes,
                masked=any(byte != 0xFF for byte in mask_bytes),
                address_sensitive=address_sensitive,
                context_hex=blob[context_start:context_end].hex(),
            )
        )
    return results


def _sections_for(
    exe: Path, *, macho_factory=MachO
) -> list[macho.TextSection]:
    return list(macho.iter_text_sections(exe, macho_factory=macho_factory))


def _matches_in_data(
    data: bytes,
    sections: Sequence[macho.TextSection],
    specs: Sequence[PatchSpec],
    arches: Sequence[str],
    *,
    context_bytes: int = 0,
) -> list[MatchResult]:
    matches: list[MatchResult] = []
    for spec in specs:
        if spec.arch not in arches:
            continue
        for section in sections:
            if section.arch != spec.arch:
                continue
            blob = data[section.file_offset : section.file_offset + section.size]
            matches.extend(
                _matches_in_blob(
                    blob,
                    spec,
                    vm_address=section.vm_address,
                    file_offset=section.file_offset,
                    section=section.name,
                    context_bytes=context_bytes,
                )
            )
    return matches


def find_matches(
    exe: Path | str,
    specs: Sequence[PatchSpec] | None = None,
    *,
    arches: Iterable[str] | None = None,
    context_bytes: int = 0,
    macho_factory=MachO,
) -> list[MatchResult]:
    exe = Path(exe)
    active_specs = PATCH_SPECS if specs is None else tuple(specs)
    validate_specs(active_specs)
    selected = _selected_arches(active_specs, arches)
    data = exe.read_bytes()
    sections = _sections_for(exe, macho_factory=macho_factory)
    return _matches_in_data(
        data, sections, active_specs, selected, context_bytes=context_bytes
    )


def _group_matches(
    matches: Sequence[MatchResult],
) -> dict[tuple[str, str], list[MatchResult]]:
    grouped: dict[tuple[str, str], list[MatchResult]] = {}
    for match in matches:
        grouped.setdefault((match.arch, match.name), []).append(match)
    return grouped


def _check_architecture_presence(
    exe: Path,
    specs: Sequence[PatchSpec],
    selected: Sequence[str],
    sections: Sequence[macho.TextSection],
) -> None:
    available = {section.arch for section in sections}
    required = {arch for arch in selected if any(spec.arch == arch for spec in specs)}
    missing = sorted(required - available)
    if missing:
        raise SyncError(f"{exe} is missing required architecture(s): {missing}")


def verify_specs(
    exe: Path | str,
    arches: Iterable[str] | None = None,
    specs: Sequence[PatchSpec] | None = None,
    *,
    macho_factory=MachO,
) -> list[str]:
    exe = Path(exe)
    active_specs = PATCH_SPECS if specs is None else tuple(specs)
    validate_specs(active_specs)
    selected = _selected_arches(active_specs, arches)
    data = exe.read_bytes()
    sections = _sections_for(exe, macho_factory=macho_factory)
    _check_architecture_presence(exe, active_specs, selected, sections)
    matches = _matches_in_data(data, sections, active_specs, selected)
    grouped = _group_matches(matches)
    verified: list[str] = []
    for spec in active_specs:
        if spec.arch not in selected:
            continue
        found = len(grouped.get((spec.arch, spec.name), []))
        if found != spec.expected_count:
            raise SyncError(
                f"{spec.arch}:{spec.name} anchor mismatch: "
                f"expected {spec.expected_count}, found {found}"
            )
        verified.append(f"{spec.arch}:{spec.name}x{found}")
    return verified


def verify_residual(
    exe: Path | str,
    arches: Iterable[str] | None = None,
    specs: Sequence[PatchSpec] | None = None,
    *,
    macho_factory=MachO,
) -> None:
    exe = Path(exe)
    active_specs = PATCH_SPECS if specs is None else tuple(specs)
    selected = _selected_arches(active_specs, arches)
    data = exe.read_bytes()
    sections = _sections_for(exe, macho_factory=macho_factory)
    _check_architecture_presence(exe, active_specs, selected, sections)
    matches = _matches_in_data(data, sections, active_specs, selected)
    if matches:
        grouped = _group_matches(matches)
        details = ", ".join(
            f"{arch}:{name}x{len(items)}"
            for (arch, name), items in sorted(grouped.items())
        )
        raise SyncError(f"patch anchor bytes still present: {details}")


def _atomic_write(path: Path, data: bytes) -> None:
    mode = path.stat().st_mode & 0o777
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    temporary = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(mode)
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def apply_specs(
    exe: Path | str,
    arches: Iterable[str] | None = None,
    specs: Sequence[PatchSpec] | None = None,
    *,
    macho_factory=MachO,
) -> list[str]:
    exe = Path(exe)
    active_specs = PATCH_SPECS if specs is None else tuple(specs)
    validate_specs(active_specs)
    selected = _selected_arches(active_specs, arches)
    original = exe.read_bytes()
    sections = _sections_for(exe, macho_factory=macho_factory)
    _check_architecture_presence(exe, active_specs, selected, sections)
    matches = _matches_in_data(original, sections, active_specs, selected)
    grouped = _group_matches(matches)
    applied: list[str] = []
    edits: list[tuple[int, bytes, str]] = []
    for spec in active_specs:
        if spec.arch not in selected:
            continue
        spec_matches = grouped.get((spec.arch, spec.name), [])
        if len(spec_matches) != spec.expected_count:
            raise SyncError(
                f"{spec.arch}:{spec.name} anchor mismatch: "
                f"expected {spec.expected_count}, found {len(spec_matches)}"
            )
        for match in spec_matches:
            for edit in spec.edits:
                absolute = match.file_offset + edit.offset
                expected = original[absolute : absolute + len(edit.value)]
                if expected != edit.value:
                    raise SyncError(
                        f"{spec.name}: edit at {absolute:#x} does not match expected bytes"
                    )
                edits.append((absolute, edit.replace, spec.name))
        applied.append(f"{spec.arch}:{spec.name}x{len(spec_matches)}")
    edits.sort(key=lambda item: item[0])
    previous_end = -1
    for offset, replacement, name in edits:
        if offset < previous_end:
            raise SyncError(f"overlapping patch edit from {name} at {offset:#x}")
        previous_end = offset + len(replacement)
    patched = bytearray(original)
    for offset, replacement, _ in edits:
        patched[offset : offset + len(replacement)] = replacement
    residual = _matches_in_data(bytes(patched), sections, active_specs, selected)
    if residual:
        grouped_residual = _group_matches(residual)
        details = ", ".join(
            f"{arch}:{name}x{len(items)}"
            for (arch, name), items in sorted(grouped_residual.items())
        )
        raise SyncError(f"patched binary still matches anchors: {details}")
    _atomic_write(exe, bytes(patched))
    return applied


def audit_specs(
    exe: Path | str,
    arches: Iterable[str] | None = None,
    specs: Sequence[PatchSpec] | None = None,
    *,
    context_bytes: int = 0,
    macho_factory=MachO,
) -> dict[str, Any]:
    exe = Path(exe)
    active_specs = PATCH_SPECS if specs is None else tuple(specs)
    validate_specs(active_specs)
    selected = _selected_arches(active_specs, arches)
    sections = _sections_for(exe, macho_factory=macho_factory)
    available = tuple(sorted({section.arch for section in sections}))
    data = exe.read_bytes()
    matches = _matches_in_data(
        data, sections, active_specs, selected, context_bytes=context_bytes
    )
    grouped = _group_matches(matches)
    errors: list[str] = []
    missing = sorted(
        {
            arch
            for arch in selected
            if any(spec.arch == arch for spec in active_specs)
            and arch not in available
        }
    )
    errors.extend(f"missing architecture: {arch}" for arch in missing)
    spec_reports: list[dict[str, Any]] = []
    for spec in active_specs:
        if spec.arch not in selected:
            continue
        spec_matches = grouped.get((spec.arch, spec.name), [])
        count = len(spec_matches)
        ok = count == spec.expected_count
        if not ok and spec.arch not in missing:
            errors.append(
                f"{spec.arch}:{spec.name}: expected {spec.expected_count}, found {count}"
            )
        spec_reports.append(
            {
                "name": spec.name,
                "arch": spec.arch,
                "description": spec.description,
                "expected_count": spec.expected_count,
                "match_count": count,
                "exact_count": sum(1 for match in spec_matches if match.exact),
                "masked_count": sum(1 for match in spec_matches if match.masked),
                "address_sensitive": spec.address_sensitive,
                "verified_upstream": dict(spec.verified_upstream),
                "matches": [
                    {
                        "vm_address": match.vm_address,
                        "file_offset": match.file_offset,
                        "section": match.section,
                        "exact": match.exact,
                        "context_hex": match.context_hex,
                    }
                    for match in spec_matches
                ],
            }
        )
    return {
        "executable": str(exe),
        "requested_arches": list(selected),
        "available_arches": list(available),
        "specs": spec_reports,
        "ok": not errors,
        "errors": errors,
    }


PATCH_SPECS = build_patch_specs()
