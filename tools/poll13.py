"""轮询 DIAG13 日志：盯 5 个计数 + 实时抓 BuildReq/BuildRes（以及 WL_dtor_full / MW_dtor 峰值）。

用法:
  python tools\\poll13.py [秒数] [输出文件]
  例: python tools\\poll13.py 180 out\\poll13.txt
"""
import struct
import sys
import time

sys.path.insert(0, r"D:\fw203\level_histo\a7c-dualhud\ram")
import ram_dualhud as R  # noqa: E402

LOG = 0x1480000
MAGIC = 0x58333144
dur = float(sys.argv[1]) if len(sys.argv) > 1 else 120
out_path = sys.argv[2] if len(sys.argv) > 2 else None
pid = R.pid()
lib = R.module_base(pid, "libObj.so")
base = lib + LOG
fout = open(out_path, "w", encoding="utf-8") if out_path else None


def say(s):
    print(s, flush=True)
    if fout:
        fout.write(s + "\n")
        fout.flush()


def read_hdr():
    h = R.read_mem(pid, base, 0x40)
    idx, total = struct.unpack_from("<2I", h, 0)
    c = struct.unpack_from("<5I", h, 8)
    magic = struct.unpack_from("<I", h, 0x30)[0]
    return idx, total, c, magic


def read_ring():
    raw = bytearray()
    off = base + 0x40
    left = 256 * 16
    while left > 0:
        n = min(left, 512)
        raw += R.read_mem(pid, off, n)
        off += n
        left -= n
    return bytes(raw)


idx, total, c, magic = read_hdr()
say("start pid=%d lib=%#010x idx=%d total=%d magic=%08X counts=%s"
    % (pid, lib, idx, total, magic, c))
if magic != MAGIC:
    say("!! magic 不是 DAG13")
    sys.exit(1)
seen = total
last_key = None
t0 = time.time()

while time.time() - t0 < dur:
    try:
        idx, total, c, magic = read_hdr()
        key = (total,) + tuple(c)
        if key != last_key:
            say("%6.1fs total=%d setA=%d dfull=%d mwdtor=%d req=%d res=%d"
                % (time.time() - t0, total, c[0], c[1], c[2], c[3], c[4]))
            last_key = key
        if total != seen and total > seen:
            ring = read_ring()
            new = min(total - seen, 256)
            agg = {}
            for k in range(new):
                seq_abs = seen + k
                fid, this, arg, seq = struct.unpack_from("<4I", ring, (seq_abs % 256) * 16)
                if fid == 4:
                    say("  >> BuildReq req=0x%08X r5=0x%08X caller=0x%08X (seq=%d)"
                        % (this, arg, seq, seq_abs))
                elif fid == 5:
                    say("  >> BuildRes found=0x%08X req=0x%08X caller=0x%08X (seq=%d)"
                        % (this, arg, seq, seq_abs))
                elif fid == 2:
                    say("  >> WL_dtor_full this=0x%08X lr=0x%08X ret=0x%08X (seq=%d)"
                        % (this, arg, seq, seq_abs))
                elif fid == 3:
                    agg.setdefault(3, []).append(this)
                elif fid == 1:
                    agg[1] = agg.get(1, 0) + 1
            if 3 in agg:
                say("  >> MW_dtor x%d this0=0x%08X thisN=0x%08X" % (len(agg[3]), agg[3][0], agg[3][-1]))
            if 1 in agg:
                say("  >> WL_setAngle +%d" % agg[1])
            seen = total
    except Exception as exc:  # noqa: BLE001
        say("err %s" % exc)
    time.sleep(0.2)
idx, total, c, magic = read_hdr()
say("end total=%d setA=%d dfull=%d mwdtor=%d req=%d res=%d"
    % (total, c[0], c[1], c[2], c[3], c[4]))
if fout:
    fout.close()