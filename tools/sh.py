"""联机：往相机终端塞一条 busybox 命令，打印输出。

用法：python tools\\sh.py "ls -la /tmp_bt/mods"
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.environ.get("ZV_PROBE_DIR", r"D:\fw203\touch_probe"))
import cam  # noqa: E402

cmd = sys.argv[1]
r = cam.send("busybox " + cmd, "sh", timeout=60)
print(r.get("output", "").rstrip())
err = r.get("error") or r.get("stderr")
if err:
    print("ERR:", err)