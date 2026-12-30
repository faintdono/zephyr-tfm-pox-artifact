# -----------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# -----------------------------------------------------------------------------

"""Reference value for the PoX FUNCTION_ADDRESS claim.

The device does not measure the attested function at run time. Its
code is covered by the boot measurement of the non-secure image
(SW_COMPONENTS), as in a plain Initial Attestation Token. What a PoX
token adds is the address that was called, so the verifier compares
that address with where the function sits in its own build of the
image (the same build whose measurement it expects in SW_COMPONENTS).
"""


def elf_function_address(elf_path, name):
    """Address of function `name` in elf_path, Thumb bit included as
    the symbol table has it. Raises ValueError when there is no such
    function symbol."""
    # Imported here: only --elf needs pyelftools.
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection

    with open(elf_path, 'rb') as f:
        for sec in ELFFile(f).iter_sections():
            if not isinstance(sec, SymbolTableSection):
                continue
            for sym in sec.iter_symbols():
                if sym.name == name and sym['st_info']['type'] == 'STT_FUNC':
                    return sym['st_value']
    raise ValueError('no function symbol {!r} in {}'.format(name, elf_path))
