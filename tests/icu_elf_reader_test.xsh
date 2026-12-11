use icu_elf_reader

const sample = """
Symbol table '.symtab' contains 4 entries:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     1: 0000000000000100   150 FUNC    GLOBAL DEFAULT   12 u_init_78
     2: 0000000000000200    64 OBJECT  GLOBAL DEFAULT   15 icudt78_dat
     3: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND u_strFromUTF8_78
"""
const dynamic = """
 0x0000000000000001 (NEEDED) Shared library: [libc.musl-x86_64.so.1]
 0x0000000000000001 (NEEDED) Shared library: [libicuuc.so.78]
 0x000000000000000e (SONAME) Library soname: [not-needed.so]
"""
let rows = icu_elf_reader.symbols(sample)
assert rows.len() == 3
assert rows[0].name == "u_init_78" and rows[0].kind == "FUNC" and rows[0].section == "12" and rows[0].size == "150"
assert rows[1].name == "icudt78_dat" and rows[1].kind == "OBJECT" and rows[1].section == "15" and rows[1].size == "64"
assert rows[2].name == "u_strFromUTF8_78" and rows[2].section == "UND"
assert [row.name for row in rows if row.section != "UND"] == ["u_init_78", "icudt78_dat"]
assert icu_elf_reader.dependencies(" 0x1 (NEEDED) Shared library: [libc.musl-x86_64.so.1]\n") == ["libc.musl-x86_64.so.1"]
assert icu_elf_reader.dependencies(dynamic) == ["libc.musl-x86_64.so.1", "libicuuc.so.78"]
assert icu_elf_reader.dependencies("") == []
assert icu_elf_reader.symbols("") == []
print "ELF observation reader controls passed"
