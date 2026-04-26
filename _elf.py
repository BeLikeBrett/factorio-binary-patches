"""Minimal ELF64 parser shared between the patcher scripts.

Just enough of the ELF format to: locate a function by mangled symbol
name (.symtab / .dynsym lookup), and translate a virtual address into a
file offset using LOAD program headers. No external dependencies.
"""

import struct
from pathlib import Path


class Elf64:
    def __init__(self, path: Path):
        self.path = Path(path)
        with self.path.open("rb") as f:
            self.data = f.read()
        if self.data[:4] != b"\x7fELF" or self.data[4] != 2:
            raise ValueError(f"Not an ELF64 file: {path}")

        (self.e_phoff, self.e_shoff) = struct.unpack_from("<QQ", self.data, 0x20)
        (self.e_phentsize, self.e_phnum, self.e_shentsize, self.e_shnum,
         self.e_shstrndx) = struct.unpack_from("<HHHHH", self.data, 0x36)

        self._load_sections()

    def _load_sections(self):
        self.sections = []
        for i in range(self.e_shnum):
            off = self.e_shoff + i * self.e_shentsize
            (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
             sh_link, sh_info, sh_addralign, sh_entsize) = struct.unpack_from(
                "<IIQQQQIIQQ", self.data, off)
            self.sections.append({
                "name_off": sh_name, "type": sh_type, "flags": sh_flags,
                "addr": sh_addr, "offset": sh_offset, "size": sh_size,
                "link": sh_link, "info": sh_info, "entsize": sh_entsize,
                "name": "",
            })
        shstr = self.sections[self.e_shstrndx]
        strtab = self.data[shstr["offset"]: shstr["offset"] + shstr["size"]]
        for s in self.sections:
            end = strtab.find(b"\x00", s["name_off"])
            s["name"] = strtab[s["name_off"]:end].decode("utf-8", errors="replace")

    def section(self, name):
        for s in self.sections:
            if s["name"] == name:
                return s
        return None

    def find_symbol(self, want: str):
        """Return (st_value, st_size) for the symbol or None."""
        for symtab_name, strtab_name in [(".symtab", ".strtab"),
                                          (".dynsym", ".dynstr")]:
            symtab = self.section(symtab_name)
            strtab = self.section(strtab_name)
            if not symtab or not strtab:
                continue
            entsize = symtab["entsize"] or 24
            n = symtab["size"] // entsize
            base_off = symtab["offset"]
            str_off = strtab["offset"]
            str_sz = strtab["size"]
            for i in range(n):
                off = base_off + i * entsize
                (st_name, st_info, st_other, st_shndx,
                 st_value, st_size) = struct.unpack_from(
                    "<IBBHQQ", self.data, off)
                if st_name == 0:
                    continue
                end = self.data.find(b"\x00", str_off + st_name,
                                     str_off + str_sz)
                name = self.data[str_off + st_name:end].decode(
                    "utf-8", errors="replace")
                if name == want:
                    return (st_value, st_size)
        return None

    def va_to_file_offset(self, va: int):
        for i in range(self.e_phnum):
            off = self.e_phoff + i * self.e_phentsize
            (p_type, p_flags, p_offset, p_vaddr, p_paddr,
             p_filesz, p_memsz, p_align) = struct.unpack_from(
                "<IIQQQQQQ", self.data, off)
            if p_type != 1:  # PT_LOAD
                continue
            if p_vaddr <= va < p_vaddr + p_filesz:
                return p_offset + (va - p_vaddr)
        return None

    def find_signature_in_symbol(self, sym_name: str, signature: bytes):
        """Find `signature` within the function body. Returns the absolute
        file offset, or None if not present. Raises if the symbol is missing."""
        sym = self.find_symbol(sym_name)
        if sym is None:
            raise RuntimeError(
                f"Symbol '{sym_name}' not found — Factorio may have renamed it.")
        va, size = sym
        func_off = self.va_to_file_offset(va)
        if func_off is None:
            raise RuntimeError(f"Could not map VA 0x{va:x} to file offset.")
        end = func_off + (size if size > 0 else 0x4000)
        region = self.data[func_off:end]
        idx = region.find(signature)
        if idx < 0:
            return None
        return func_off + idx
