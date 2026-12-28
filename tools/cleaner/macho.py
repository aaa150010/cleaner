from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from macholib.MachO import MachO

from .errors import SyncError


CPU_TYPE_ARM64 = 0x0100000C
CPU_TYPE_X86_64 = 0x01000007

FAT_MACHO_MAGICS = {
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
}
THIN_MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
}


@dataclass(frozen=True)
class TextSection:
    arch: str
    name: str
    vm_address: int
    file_offset: int
    size: int


def is_macho_file(path: Path) -> bool:
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        return False
    try:
        with path.open("rb") as handle:
            magic = handle.read(4)
    except OSError:
        return False
    return magic in FAT_MACHO_MAGICS or magic in THIN_MACHO_MAGICS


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


def architecture_name(header) -> str | None:
    cputype = header.header.cputype
    if cputype == CPU_TYPE_ARM64:
        return "arm64"
    if cputype == CPU_TYPE_X86_64:
        return "x86_64"
    return None


def available_architectures(
    path: Path, *, macho_factory=MachO
) -> tuple[str, ...]:
    path = Path(path)
    try:
        macho = macho_factory(str(path))
    except Exception as exc:
        raise SyncError(f"unable to parse Mach-O {path}: {exc}") from exc
    arches = {
        arch
        for header in macho.headers
        if (arch := architecture_name(header)) is not None
    }
    return tuple(sorted(arches))


def iter_text_sections(
    path: Path, *, macho_factory=MachO
) -> Iterator[TextSection]:
    path = Path(path)
    try:
        macho = macho_factory(str(path))
    except Exception as exc:
        raise SyncError(f"unable to parse Mach-O {path}: {exc}") from exc
    for header in macho.headers:
        arch = architecture_name(header)
        if arch is None:
            continue
        for section in macho_sections(header):
            if section_name(section) != "__text":
                continue
            yield TextSection(
                arch=arch,
                name="__text",
                vm_address=int(section.addr),
                file_offset=section_file_offset(header, section),
                size=int(section.size),
            )
