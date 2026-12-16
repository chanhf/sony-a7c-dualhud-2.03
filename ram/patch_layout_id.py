"""把「要 0x02008029 记录」改成「要 0x0200802a 记录」（纯内存，只读校验 + 可回滚）。

背景：A7C 2.03 的版式 id 不是从 uxc 记录里读的，而是硬编码在 viewUnified2.so 的
常量返回 thunk 里。0x02008029（水平仪那一档）只有两处，都是 thunk 立即数：

    thunk 0x2499e8: 80 b5 00 af 00 48 80 bd | 29 80 00 02   <- 立即数在 0x2499f0
    thunk 0x249a00: 80 b5 00 af 00 48 80 bd | 29 80 00 02   <- 立即数在 0x249a08

0x2a 槽的记录 = 0x29 槽的全部 40 个控件 + 2 个（0x51796e00 / 0x6f81f01a），
所以把 id 改成 0x2a 就等于让那一档直接渲染「水平仪 + 直方图」版式，
不需要自己拼 2785 字节记录，也不存在 r_len 不匹配的问题。

用法：
    python ram/patch_layout_id.py verify    # 只读，核对两个 thunk 原样、打印将写入的字节
    python ram/patch_layout_id.py apply     # 写入 0x0200802a，回读比对
    python ram/patch_layout_id.py restore   # 写回 0x02008029，回读比对
"""
import argparse
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ram_dualhud as R  # noqa: E402

MODULE = "viewUnified2.so"

# (thunk 地址, 立即数地址)；thunk 是 13 字节常量返回体，立即数落在第 9..12 字节
THUNKS = [
    (0x2499E8, 0x2499F0),
    (0x249A00, 0x249A08),
]
THUNK_HEAD = bytes.fromhex("80 b5 00 af 00 48 80 bd")  # push r7,lr / add r7,sp,#0 / ldr r0,[pc] / pop r7,pc
ID_LEVEL = (0x02008029).to_bytes(4, "little")
ID_ALL = (0x0200802A).to_bytes(4, "little")


def selfcheck(base, pid):
    """逐项核对：thunk 头字节、立即数当前值、两处是否一致。任一项不符即 fail-closed。"""
    ok = True
    for thunk, imm in THUNKS:
        head = R.read_mem(pid, base + thunk, 8)
        cur = R.read_mem(pid, base + imm, 4)
        good_head = head == THUNK_HEAD
        good_id = cur in (ID_LEVEL, ID_ALL)
        print(
            "  thunk %#x: 头=%s %s  立即数=%s %s"
            % (
                thunk,
                head.hex(" "),
                "OK" if good_head else "!! 不是常量返回体",
                cur.hex(" "),
                ("=0x02008029" if cur == ID_LEVEL else "=0x0200802a" if cur == ID_ALL else "!! 未知值"),
            )
        )
        ok = ok and good_head and good_id
    return ok


def write_id(base, pid, value, expect_before=None):
    for thunk, imm in THUNKS:
        cur = R.read_mem(pid, base + imm, 4)
        if expect_before is not None and cur != expect_before:
            raise SystemExit("中止：%#x 当前是 %s，不是预期的 %s" % (imm, cur.hex(" "), expect_before.hex(" ")))
        R.write_mem(pid, base + imm, value)
        back = R.read_mem(pid, base + imm, 4)
        print("  写 %#x <- %s  回读 %s  %s" % (imm, value.hex(" "), back.hex(" "), "OK" if back == value else "!! 未落地"))


def offline_check(path=None):
    """不开相机也能跑的自检：直接对本地 .so 核对 thunk 头与立即数。

    viewUnified2.so 第一个 PT_LOAD 的 p_offset == p_vaddr == 0，所以文件偏移就是虚拟地址。
    """
    path = path or os.path.join(R.ROOT, "fw", MODULE)
    d = open(path, "rb").read()
    print("离线自检 %s (%d B)" % (path, len(d)))
    ok = True
    for thunk, imm in THUNKS:
        head = d[thunk:thunk + 8]
        cur = d[imm:imm + 4]
        good = head == THUNK_HEAD and cur in (ID_LEVEL, ID_ALL)
        print("  thunk %#x 头=%s 立即数=%s %s"
              % (thunk, head.hex(" "), cur.hex(" "), "OK" if good else "!! 不符"))
        ok = ok and good
    # 唯一性：整个文件里 id 只能出现在这两处
    total = d.count(ID_LEVEL)
    print("  整个 .so 中 0x02008029 出现 %d 次（期望 2）%s" % (total, "OK" if total == 2 else "!! 数目不对"))
    ok = ok and total == 2
    print("结论：%s" % ("通过，可上机" if ok else "不通过，禁止上机"))
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["offline", "verify", "apply", "restore"])
    args = ap.parse_args()

    if args.cmd == "offline":
        sys.exit(0 if offline_check() else 1)

    pid = R.pid()
    base = R.module_base(pid, MODULE)
    if not base:
        raise SystemExit("拿不到 %s 基址（相机没连上？）" % MODULE)
    print("pid=%d  %s 基址=%#x" % (pid, MODULE, base))

    if not selfcheck(base, pid):
        raise SystemExit("自检不通过，未做任何写入")

    if args.cmd == "verify":
        print("将写入: %s -> %s" % (ID_LEVEL.hex(" "), ID_ALL.hex(" ")))
        print("回滚值: %s" % ID_LEVEL.hex(" "))
        return
    if args.cmd == "apply":
        write_id(base, pid, ID_ALL, expect_before=ID_LEVEL)
    else:
        write_id(base, pid, ID_LEVEL, expect_before=ID_ALL)

    print("自检(写入后):")
    if not selfcheck(base, pid):
        raise SystemExit("写入后自检失败——请立刻执行 restore")


if __name__ == "__main__":
    main()
