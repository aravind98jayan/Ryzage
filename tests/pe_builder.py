"""Builds tiny but structurally valid PE32 files for tests that use real pefile."""

import struct

FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000


def build_pe(sections, entry_rva=0x1000, timestamp=0x5F000000):
    """sections: list of (name:str, characteristics:int, data:bytes)."""
    n = len(sections)
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x14C, n, timestamp, 0, 0, 224, 0x0102)
    opt = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B, 1, 0, 0x200, 0, 0, entry_rva, 0x1000, 0x2000, 0x400000,
        SECT_ALIGN, FILE_ALIGN, 4, 0, 0, 0, 4, 0, 0,
        SECT_ALIGN * (n + 1), FILE_ALIGN, 0, 3, 0,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + bytes(16 * 8)
    assert len(opt) == 224, len(opt)

    raw_ptr = FILE_ALIGN
    headers, bodies = b"", b""
    for i, (name, chars, data) in enumerate(sections):
        padded = data + bytes((-len(data)) % FILE_ALIGN)
        headers += struct.pack(
            "<8sIIIIIIHHI", name.encode().ljust(8, b"\x00"), max(len(data), 1),
            SECT_ALIGN * (i + 1), len(padded), raw_ptr, 0, 0, 0, 0, chars)
        bodies += padded
        raw_ptr += len(padded)

    head = bytes(dos) + b"PE\x00\x00" + coff + opt + headers
    head += bytes(FILE_ALIGN - len(head))
    return head + bodies
