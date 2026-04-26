"""Minimal PE32+ parser for the Windows patcher.

Just enough of the PE format to: enumerate sections, translate
RVAs/VAs into file offsets, and search for byte signatures inside
the .text section. No external dependencies.

Why no symbol lookup: Wube's Windows release does not ship a PDB
alongside `factorio.exe`, and the binary's COFF symbol table is
stripped (Characteristics has IMAGE_FILE_LOCAL_SYMS_STRIPPED). So
unlike the Linux build, we can't look up `AchievementStats::allowed`
by name — every patch site must be located via byte signature.
"""

import struct
from pathlib import Path


class PE64:
    def __init__(self, path: Path):
        self.path = Path(path)
        with self.path.open("rb") as f:
            self.data = f.read()
        if self.data[:2] != b"MZ":
            raise ValueError(f"Not a PE file (no MZ header): {path}")
        e_lfanew = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError(f"Bad PE signature at 0x{e_lfanew:x}: {path}")
        self.pe_off = e_lfanew

        coff_off = e_lfanew + 4
        (self.machine, self.num_sections, _ts, _symptr, _nsyms,
         self.opt_size, self.characteristics) = struct.unpack_from(
            "<HHIIIHH", self.data, coff_off)
        if self.machine != 0x8664:
            raise ValueError(
                f"Not x86_64 (machine=0x{self.machine:x}); "
                f"this script only supports 64-bit Factorio.")

        self.opt_off = coff_off + 20
        magic = struct.unpack_from("<H", self.data, self.opt_off)[0]
        if magic != 0x20B:
            raise ValueError(
                f"Not PE32+ (magic=0x{magic:x}); expected 64-bit binary.")
        self.image_base = struct.unpack_from(
            "<Q", self.data, self.opt_off + 24)[0]

        self.section_off = self.opt_off + self.opt_size
        self._load_sections()

    def _load_sections(self):
        self.sections = []
        for i in range(self.num_sections):
            off = self.section_off + i * 40
            name = self.data[off:off + 8].rstrip(b"\x00").decode(
                "utf-8", errors="replace")
            (vsize, vaddr, rsize, roff) = struct.unpack_from(
                "<IIII", self.data, off + 8)
            self.sections.append({
                "name": name,
                "virtual_size": vsize,
                "virtual_address": vaddr,
                "raw_size": rsize,
                "raw_offset": roff,
            })

    def section(self, name):
        for s in self.sections:
            if s["name"] == name:
                return s
        return None

    def rva_to_file_offset(self, rva: int):
        for s in self.sections:
            extent = max(s["virtual_size"], s["raw_size"])
            if s["virtual_address"] <= rva < s["virtual_address"] + extent:
                return s["raw_offset"] + (rva - s["virtual_address"])
        return None

    def va_to_file_offset(self, va: int):
        return self.rva_to_file_offset(va - self.image_base)

    def find_all(self, signature: bytes, section_name: str = ".text"):
        """Return all file offsets where `signature` occurs inside the
        given section. Empty list if none."""
        s = self.section(section_name)
        if s is None:
            raise RuntimeError(f"Section '{section_name}' not found.")
        end = s["raw_offset"] + s["raw_size"]
        region = self.data[s["raw_offset"]:end]
        out = []
        i = 0
        while True:
            j = region.find(signature, i)
            if j < 0:
                break
            out.append(s["raw_offset"] + j)
            i = j + 1
        return out

    def find_unique(self, signature: bytes, section_name: str = ".text"):
        """Return file offset if `signature` occurs exactly once in the
        section. Returns None for zero matches. Raises for multiple."""
        hits = self.find_all(signature, section_name)
        if not hits:
            return None
        if len(hits) > 1:
            raise RuntimeError(
                f"Signature {signature.hex(' ')} occurs {len(hits)} times "
                f"in {section_name} (first at 0x{hits[0]:x}). Need a "
                f"longer or more specific signature.")
        return hits[0]
