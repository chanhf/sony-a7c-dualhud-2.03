import sys, re
from elftools.elf.elffile import ELFFile

pats = re.compile(r"(Layout|ResId|ResID|resid|Record|Histo|histo|Level|level|Route|route|Widget|widget)", re.I)

for path in sys.argv[1:]:
    with open(path, "rb") as f:
        e = ELFFile(f)
        dyn = e.get_section_by_name(".dynsym")
        print(f"=== {path}  ({dyn.num_symbols()} dynsyms)")
        n = 0
        for s in dyn.iter_symbols():
            name = s.name
            if not name:
                continue
            if pats.search(name):
                n += 1
                print(f"  {s['st_value']:#010x} {s['st_size']:>7} {s['st_info']['type']:>10} {name}")
        print(f"  matched {n}")
