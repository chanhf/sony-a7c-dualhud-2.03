"""把 offsets/*.json 转成 C 头文件。

用法：python gen_offsets.py --json ../offsets/a7c-203.json --out ../src/dual_hud_offsets.h
"""
import argparse
import json


def num(v):
    return v if isinstance(v, int) else int(v, 0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    cfg = json.load(open(args.json, encoding="utf-8"))
    hook = cfg["hook"]
    lay = cfg["layout"]
    files = cfg["files"]

    lines = [
        "/* 由 tools/gen_offsets.py 生成，不要手改。 */",
        "#ifndef DUAL_HUD_OFFSETS_H",
        "#define DUAL_HUD_OFFSETS_H",
        "",
        f'#define DH_FIRMWARE           "{cfg["firmware"]}"',
        "",
        "/* 模块指纹（加载时比对，不匹配则整体不启用） */",
        f'#define DH_LIBOBJ_SHA256      "{files["libObj.so"]["sha256"]}"',
        f"#define DH_LIBOBJ_SIZE        {files['libObj.so']['size']}u",
        f'#define DH_VU2_SHA256         "{files["viewUnified2.so"]["sha256"]}"',
        "",
        "/* P0：资源记录替换 */",
        f'#define DH_MODULE             "{hook["module"]}"',
        f'#define DH_GETRESID_SLOT      {num(hook["got_slot_vaddr"]):#010x}u',
        f'#define DH_GETRESID_REAL      {num(hook["real_vaddr"]):#010x}u',
        "",
        "/* 目标版式 */",
        f'#define DH_TARGET_RES_ID      {num(lay["target_res_id"]):#010x}u',
        f"#define DH_ORIG_LEN           {lay['orig_len']}u",
        f'#define DH_ORIG_TBL           {num(lay["orig_tbl"]):#010x}u',
        f'#define DH_ORIG_W_END         {num(lay["orig_w_end"]):#010x}u',
        f'#define DH_ORIG_WIDGETS       {lay["orig_widget_count"]}u',
        f'#define DH_PATCHED_LEN        {lay["patched_len"]}u',
        f'#define DH_NEW_MASTER_ID      {num(lay["new_master_id"]):#010x}u',
        "",
        "/* 运行时开关与路径 */",
        f'#define DH_ENABLE_FLAG        "{cfg["tunables"]["enable_flag"]}"',
        f'#define DH_PAYLOAD_PATH       "{cfg["payload"]["default_path"]}"',
        "",
        "#endif",
        "",
    ]
    open(args.out, "w", encoding="utf-8", newline="\n").write("\n".join(lines))
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
