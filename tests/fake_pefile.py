"""Minimal stand-in for the parts of `pefile` that Ryzage uses, so the PE
logic can be unit-tested deterministically (and without pefile installed)."""

import types

DIRECTORY_ENTRY = {
    "IMAGE_DIRECTORY_ENTRY_IMPORT": 1,
    "IMAGE_DIRECTORY_ENTRY_SECURITY": 4,
    "IMAGE_DIRECTORY_ENTRY_TLS": 9,
    "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR": 14,
}


class PEFormatError(Exception):
    pass


class FakeSection:
    def __init__(self, name, chars, data=b"", virtual_address=0x1000, virtual_size=None, raw_size=None):
        self.Name = name.encode().ljust(8, b"\x00")
        self.Characteristics = chars
        self._data = data
        self.VirtualAddress = virtual_address
        self.Misc_VirtualSize = virtual_size if virtual_size is not None else len(data)
        self.SizeOfRawData = raw_size if raw_size is not None else len(data)

    def get_data(self):
        return self._data


def _imp(name):
    return types.SimpleNamespace(name=name.encode() if name else None)


def make_pe_class(sections, imports=(), ordinals=0, entry_point=0x1000, timestamp=1_600_000_000,
                  cert=(0, 0), overlay_start=None, dll=False, dotnet=False, tls=False, imphash="abc123"):
    """Return a PE class whose instances look like a parsed file."""

    class FakePE:
        def __init__(self, path=None, fast_load=True, data=None):
            self.sections = list(sections)
            self.FILE_HEADER = types.SimpleNamespace(TimeDateStamp=timestamp)
            dirs = [types.SimpleNamespace(VirtualAddress=0, Size=0) for _ in range(16)]
            dirs[4] = types.SimpleNamespace(VirtualAddress=cert[0], Size=cert[1])
            if dotnet:
                dirs[14] = types.SimpleNamespace(VirtualAddress=0x2000, Size=72)
            self.OPTIONAL_HEADER = types.SimpleNamespace(DATA_DIRECTORY=dirs, AddressOfEntryPoint=entry_point)
            if imports or ordinals:
                entries = [_imp(n) for n in imports] + [_imp(None) for _ in range(ordinals)]
                self.DIRECTORY_ENTRY_IMPORT = [types.SimpleNamespace(dll=b"KERNEL32.dll", imports=entries)]
            if tls:
                self.DIRECTORY_ENTRY_TLS = types.SimpleNamespace(
                    struct=types.SimpleNamespace(AddressOfCallBacks=0x401000))

        def parse_data_directories(self, directories=None):
            return None

        def is_dll(self):
            return dll

        def get_imphash(self):
            return imphash

        def get_overlay_data_start_offset(self):
            return overlay_start

        def close(self):
            return None

    return FakePE


def make_module(pe_class):
    module = types.SimpleNamespace(
        PE=pe_class, PEFormatError=PEFormatError, DIRECTORY_ENTRY=DIRECTORY_ENTRY)
    return module
