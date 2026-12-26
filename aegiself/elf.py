"""Small dependency-free ELF64 little-endian reader used by the packer.

It intentionally only understands what AegisELF needs: section table, section
names, section data and .symtab/.strtab.  It is a parser, not a linker.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_EXEC = 2
ET_DYN = 3
SHT_SYMTAB = 2
SHT_STRTAB = 3
PT_INTERP = 3

MACHINES = {
    0x3E: "x86_64",
    0xB7: "aarch64",
    0x28: "arm",
}


class ElfError(ValueError):
    pass


@dataclass(frozen=True)
class Section:
    index: int
    name: str
    sh_type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    info: int
    addralign: int
    entsize: int


@dataclass(frozen=True)
class Symbol:
    name: str
    value: int
    size: int
    shndx: int


@dataclass(frozen=True)
class ProgramHeader:
    p_type: int
    flags: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int


class ElfFile:
    def __init__(self, data: bytes, path: str = "<memory>"):
        self.data = data
        self.path = path
        if len(data) < 64 or data[:4] != ELF_MAGIC:
            raise ElfError(f"{path}: not an ELF file")
        if data[4] != ELFCLASS64 or data[5] != ELFDATA2LSB:
            raise ElfError(f"{path}: only ELF64 little-endian is supported")
        (self.e_type, self.e_machine, _version, self.e_entry, self.e_phoff,
         self.e_shoff, _flags, _ehsize, self.e_phentsize, self.e_phnum,
         self.e_shentsize, self.e_shnum, self.e_shstrndx) = struct.unpack_from(
            "<HHIQQQIHHHHHH", data, 16)
        self.arch = MACHINES.get(self.e_machine, f"machine-{self.e_machine:#x}")
        self.program_headers = self._read_program_headers()
        self.sections = self._read_sections()
        self._by_name = {section.name: section for section in self.sections}

    @classmethod
    def from_path(cls, path: str | Path) -> "ElfFile":
        path = Path(path)
        return cls(path.read_bytes(), str(path))

    def _read_program_headers(self) -> list[ProgramHeader]:
        headers: list[ProgramHeader] = []
        if self.e_phoff == 0 or self.e_phnum == 0:
            return headers
        if self.e_phentsize < 56:
            raise ElfError("unexpected program header entry size")
        for i in range(self.e_phnum):
            offset = self.e_phoff + i * self.e_phentsize
            if offset + 56 > len(self.data):
                raise ElfError("program header table outside file")
            p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = (
                struct.unpack_from("<IIQQQQQQ", self.data, offset))
            headers.append(ProgramHeader(p_type, p_flags, p_offset, p_vaddr,
                                         p_filesz, p_memsz))
        return headers

    def _read_sections(self) -> list[Section]:
        if self.e_shoff == 0 or self.e_shnum == 0:
            return []
        if self.e_shentsize < 64:
            raise ElfError("unexpected section header entry size")
        if self.e_shstrndx >= self.e_shnum:
            raise ElfError("bad e_shstrndx")
        raw = []
        for i in range(self.e_shnum):
            offset = self.e_shoff + i * self.e_shentsize
            if offset + 64 > len(self.data):
                raise ElfError("section header table outside file")
            fields = struct.unpack_from("<IIQQQQIIQQ", self.data, offset)
            raw.append(fields)
        strtab_off, strtab_size = raw[self.e_shstrndx][4], raw[self.e_shstrndx][5]
        if strtab_off + strtab_size > len(self.data):
            raise ElfError("section name table outside file")
        names = self.data[strtab_off:strtab_off + strtab_size]
        sections = []
        for i, (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
                sh_link, sh_info, sh_addralign, sh_entsize) in enumerate(raw):
            name = self._cstr(names, sh_name)
            if sh_type != 8 and sh_size and sh_offset + sh_size > len(self.data):
                raise ElfError(f"section {name or i} outside file")
            sections.append(Section(i, name, sh_type, sh_flags, sh_addr, sh_offset,
                                    sh_size, sh_link, sh_info, sh_addralign, sh_entsize))
        return sections

    @staticmethod
    def _cstr(table: bytes, offset: int) -> str:
        if offset >= len(table):
            return ""
        end = table.find(b"\0", offset)
        if end < 0:
            end = len(table)
        return table[offset:end].decode("utf-8", "replace")

    def section(self, name: str) -> Section | None:
        return self._by_name.get(name)

    def require_section(self, name: str) -> Section:
        section = self.section(name)
        if section is None:
            raise ElfError(f"{self.path}: missing section {name}")
        return section

    def section_data(self, name: str) -> bytes:
        section = self.require_section(name)
        return self.data[section.offset:section.offset + section.size]

    def patch_section(self, data: bytearray, name: str, payload: bytes) -> None:
        section = self.require_section(name)
        if len(payload) != section.size:
            raise ElfError(f"section {name}: expected {section.size} bytes, got {len(payload)}")
        data[section.offset:section.offset + section.size] = payload

    def symbols(self) -> list[Symbol]:
        symtab = next((s for s in self.sections if s.sh_type == SHT_SYMTAB), None)
        if symtab is None:
            return []
        if symtab.link >= len(self.sections) or symtab.entsize < 24:
            raise ElfError("bad symtab link/entsize")
        strtab = self.sections[symtab.link]
        strings = self.data[strtab.offset:strtab.offset + strtab.size]
        symbols = []
        count = symtab.size // symtab.entsize
        for i in range(count):
            offset = symtab.offset + i * symtab.entsize
            st_name, _info, _other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", self.data, offset)
            symbols.append(Symbol(self._cstr(strings, st_name), st_value, st_size, st_shndx))
        return symbols

    def has_interp(self) -> bool:
        return any(ph.p_type == PT_INTERP for ph in self.program_headers)
