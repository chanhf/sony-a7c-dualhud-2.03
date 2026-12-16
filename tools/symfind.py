"""精确解析 ELF 动态符号表，按名字（demangle 前后皆可）打印地址、大小、类型。

用法:
  python -B tools/symfind.py fw/viewUnified2.so RecordPtr::getResID
  python -B tools/symfind.py fw/libObj.so getResID
"""
import sys

from elftools.elf.elffile import ELFFile

# 不做 demangle：源文件里保留原始 mangled 名，人工对照即可
# 常见片段：_ZNK5libra9RecordPtr8getResIDEv = libra::RecordPtr::getResID() const


def demangle(name):
    return name


def main():
    path = sys.argv[1]
    needles = sys.argv[2:]
    f = open(path, "rb")
    elf = ELFFile(f)
    seen = 0
    rows = []
    for secname in (".dynsym", ".symtab"):
        sec = elf.get_section_by_name(secname)
        if sec is None:
            continue
        for sym in sec.iter_symbols():
            name = sym.name
            if not name:
                continue
            seen += 1
            try:
                pretty = demangle(name)
            except Exception:
                pretty = name
            if any(n.lower() in (name.lower() + " " + pretty.lower()) for n in needles):
                rows.append((secname, sym.entry["st_value"], sym.entry["st_size"],
                             sym.entry["st_info"]["type"], pretty, name))
    print("%s: 扫描 %d 个符号，命中 %d" % (path, seen, len(rows)))
    for secname, val, size, typ, pretty, raw in sorted(rows, key=lambda r: (r[1] == 0, r[1])):
        print("  %s  addr=0x%08x  size=%-6d %-8s %s" % (secname, val, size, typ, pretty))
        if pretty != raw:
            print("       raw: %s" % raw)


if __name__ == "__main__":
    main()
