/* 由 tools/gen_offsets.py 生成，不要手改。 */
#ifndef DUAL_HUD_OFFSETS_H
#define DUAL_HUD_OFFSETS_H

#define DH_FIRMWARE           "ILCE-7C v2.03 (ILCE7CV203)"

/* 模块指纹（加载时比对，不匹配则整体不启用） */
#define DH_LIBOBJ_SHA256      "a05b335ef505cc830d1f7fbead792eca4e77dbdb4e642d2225bd9983201ddfa8"
#define DH_LIBOBJ_SIZE        21285392u
#define DH_VU2_SHA256         "236532d4434ceaf5b575aca284fbdca99c8bb4cf2eea638c3f2064feb3182d77"

/* P0：资源记录替换 */
#define DH_MODULE             "libObj.so"
#define DH_GETRESID_SLOT      0x013d2f90u
#define DH_GETRESID_REAL      0x00861121u

/* 目标版式 */
#define DH_TARGET_RES_ID      0x02008029u
#define DH_ORIG_LEN           2785u
#define DH_ORIG_TBL           0x00000038u
#define DH_ORIG_W_END         0x000009a0u
#define DH_ORIG_WIDGETS       40u
#define DH_PATCHED_LEN        2847u
#define DH_NEW_MASTER_ID      0xd1153927u

/* 运行时开关与路径 */
#define DH_ENABLE_FLAG        "/mnt/dual_hud/dual_hud.enable"
#define DH_PAYLOAD_PATH       "/mnt/dual_hud/dual_hud_slot29.bin"

#endif
