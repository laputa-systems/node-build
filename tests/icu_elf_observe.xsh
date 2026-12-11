use icu_elf_reader

if args.len() != 2 {
  eprint "usage: icu_elf_observe.xsh READ_ELF_SYMBOLS READ_ELF_DYNAMIC"
  exit 2
}
let symbol_text = fp"{args[0]}".read_text()?
let dynamic_text = fp"{args[1]}".read_text()?
for row in icu_elf_reader.symbols(symbol_text) {
  print f"symbol name={row.name} kind={row.kind} binding={row.binding} section={row.section} size={row.size}"
}
for name in icu_elf_reader.dependencies(dynamic_text) {
  print f"needed name={name}"
}
