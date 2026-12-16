"""轮询 DIAG10 日志：盯计数器 + 实时抓 fid6(WL_dtor_full) 的完整条目（防被环覆盖）。

用法：
  python tools\\poll10.py [秒数]
"""
import struct
import sys
import time

sys.path.insert(0, r"D:\fw203\level_histo\a7c-dualhud\ram")
import ram_dualhud as R  # noqa: E402

LOG = 0x1480000
dur = float(sys.argv[1]) if len(sys.argv) > 1 else 90
pid = R.pid()
lib = R.module_base(pid, "libObj.so")
base = lib + LOG
seen = 0
last_key = None
t0 = time.time()
# 起始 total（作为游标）
h = R.read_mem(pid, base, 0x40)
idx, total = struct.unpack_from("<2I", h, 0)
seen = total
magic = struct.unpack_from("<I", h, 0x30)[0]
print("start idx=%d total=%d magic=%08X" % (idx, total, magic), flush=True)

while time.time() - t0 < dur:
    try:
        h = R.read_mem(pid, base, 0x40)
        idx, total = struct.unpack_from("<2I", h, 0)
        c = struct.unpack_from("<8I", h, 8)
        key = (total, c)
        if key != last_key:
            print("%6.1fs total=%d cast=%d setA=%d feed=%d wrap=%d dtor=%d dfull=%d mwdel=%d mwdtor=%d"
                  % (time.time() - t0, total, c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]), flush=True)
            last_key = key
        if total != seen and total > seen:
            # 读整环，找新条目里的 fid6
            ring = bytearray()
            off = base + 0x40
            left = 256 * 16
            while left > 0:
                n = min(left, 512)
                ring += R.read_mem(pid, off, n)
                off += n
                left -= n
            new = min(total - seen, 256)
            for k in range(new):
                seq_abs = seen + k
                fid, this, arg, seq = struct.unpack_from("<4I", ring, (seq_abs % 256) * 16)
                if fid == 6:
                    print("  >> fid6 this=0x%08X lr=0x%08X ret=0x%08X (seq_abs=%d)"
                          % (this, arg, seq, seq_abs), flush=True)
                elif fid == 7:
                    print("  >> fid7 MW_del this=0x%08X lr=0x%08X r1=0x%08X (seq_abs=%d)"
                          % (this, arg, seq, seq_abs), flush=True)
                elif fid == 8:
                    print("  >> fid8 MW_dtor this=0x%08X lr=0x%08X ret=0x%08X (seq_abs=%d)"
                          % (this, arg, seq, seq_abs), flush=True)
            seen = total
    except Exception as exc:  # noqa: BLE001
        print("err", exc, flush=True)
    time.sleep(0.2)
print("poll end", flush=True)