import sys
from elftools.elf.elffile import ELFFile

for path in sys.argv[1:]:
    with open(path, "rb") as f:
        e = ELFFile(f)
        print(f"=== {path}")
        print("  class", e.elfclass, "machine", e.get_machine_arch(), "type", e["e_type"])
        print("  sections:", ", ".join(s.name for s in e.iter_sections() if s.name)[:400])
        for sec in (".symtab", ".dynsym"):
            if e.get_section_by_name(sec):
                s = e.get_section_by_name(sec)
                syms = list(s.iter_symbols())
                print(f"  {sec}: {len(syms)} symbols")
        st = e.get_section_by_name(".symtab")
        if st:
            names = [s.name for s in st.iter_symbols() if s.name]
            for pat in ("UserGetLayoutMode", "getResID", "LayoutMode", "Histogram", "histogram", "RecordPtr"):
                hits = [n for n in names if pat in n]
                print(f"   [{pat}] {len(hits)}: {hits[:6]}")
