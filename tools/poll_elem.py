"""轮询：viewStlrec 元素槽 + DIAG10 计数（变化才打印）。

用法：python tools\\poll_elem.py [秒数]
"""
import struct
import sys
import time

sys.path.insert(0, r"D:\fw203\level_histo\a7c-dualhud\ram")
import ram_dualhud as R  # noqa: E402

dur = float(sys.argv[1]) if len(sys.argv) > 1 else 120
pid = R.pid()
lib = R.module_base(pid, "libObj.so")
base = lib + 0x1480000
last = None
t0 = time.time()
while time.time() - t0 < dur:
    try:
        elem = struct.unpack("<I", R.read_mem(pid, 0x0e911b07, 4))[0]
        h = R.read_mem(pid, base, 0x40)
        total = struct.unpack_from("<I", h, 4)[0]
        c = struct.unpack_from("<6I", h, 8)
        key = (elem, total, c)
        if key != last:
            print("%6.1fs elem=%08X total=%d cast=%d setA=%d feed=%d wrap=%d dfull=%d"
                  % (time.time() - t0, elem, total, c[0], c[1], c[2], c[3], c[5]),
                  flush=True)
            last = key
    except Exception as exc:  # noqa: BLE001
        print("err", exc, flush=True)
    time.sleep(0.3)
print("poll end", flush=True)