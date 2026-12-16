"""轮询 DIAG7 日志头（每 0.3s 读 0x18 字节），变化时打印，看 setAngle 的爆发/停止时刻。

用法：python tools\\diag_poll.py [秒数]
"""
import struct
import sys
import time

sys.path.insert(0, r"D:\fw203\level_histo\a7c-dualhud\ram")
import ram_dualhud as R  # noqa: E402

dur = float(sys.argv[1]) if len(sys.argv) > 1 else 60
pid = R.pid()
lib = R.module_base(pid, "libObj.so")
last = None
t0 = time.time()
while time.time() - t0 < dur:
    try:
        h = R.read_mem(pid, lib + 0x1480000, 0x18)
        idx, total = struct.unpack_from("<2I", h, 0)
        c = struct.unpack_from("<4I", h, 8)
        key = (idx, total, c)
        if key != last:
            print("%6.1fs idx=%d total=%d cast=%d setA=%d feed=%d wrap=%d"
                  % (time.time() - t0, idx, total, c[0], c[1], c[2], c[3]), flush=True)
            last = key
    except Exception as exc:  # noqa: BLE001
        print("err", exc, flush=True)
    time.sleep(0.3)
print("poll end", flush=True)