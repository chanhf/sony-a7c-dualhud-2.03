/*
 * dual_hud_a7c.c — 把 A7R3A 的「水平仪 + 直方图同屏」搬到 A7C (ILCE-7C, FW 2.03)
 *
 * 设计要点（详见 docs/03）：
 *   1. 只打一处：libObj.so 的 libra::RecordPtr::getResID 的 GOT 槽。
 *   2. 不比较调用点 lr：按「资源 id + 原记录结构指纹」生效，等价且不必先找门 1。
 *   3. 不强制档位：A7C 的 UserGetLayoutMode 没有任何调用者，改它无效。
 *   4. 记录对象里的「数据指针 / 长度」两个字段在运行期自检得到（probe 会打印）。
 *
 * 状态：静态分析已完成，本文件尚未在真机上编译运行。
 *       字段定位失败时自动退化为「只记录不替换」，不会写坏内存。
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "dual_hud_offsets.h"

typedef unsigned int (*getresid_fn)(const void *self);

static getresid_fn g_orig;
static void *g_module_base;
static unsigned char *g_payload;   /* 校验过的补丁记录，不含 12 字节头 */
static uint32_t g_payload_len;
static int g_active;
static int g_dry_run;
static int g_probe;
static int g_logged;

/* ---------- 带保护的内存读：探测野指针时不至于把相机打死 ---------- */

static sigjmp_buf g_jmp;
static volatile sig_atomic_t g_guarded;

static void segv_handler(int sig)
{
    (void)sig;
    if (g_guarded) {
        g_guarded = 0;
        siglongjmp(g_jmp, 1);
    }
    _exit(97);
}

static int guard_begin(struct sigaction *old_segv)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = segv_handler;
    sigaction(SIGSEGV, &sa, old_segv);
    g_guarded = 1;
    return sigsetjmp(g_jmp, 1);
}

static void guard_end(const struct sigaction *old_segv)
{
    g_guarded = 0;
    sigaction(SIGSEGV, old_segv, NULL);
}

static int safe_read32(const void *addr, uint32_t *out)
{
    struct sigaction old;
    if (guard_begin(&old) == 0) {
        *out = *(const volatile uint32_t *)addr;
        guard_end(&old);
        return 1;
    }
    guard_end(&old);
    return 0;
}

/* ---------- 小工具 ---------- */

static uint32_t fnv1a32(const unsigned char *p, size_t n)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

static uint32_t rd32(const unsigned char *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static int load_payload(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;

    unsigned char hdr[12];
    if (fread(hdr, 1, sizeof(hdr), f) != sizeof(hdr)) {
        fclose(f);
        return -1;
    }
    uint32_t magic = rd32(hdr);
    uint32_t len = rd32(hdr + 4);
    uint32_t fnv = rd32(hdr + 8);

    if (magic != 0x44554844u || len == 0 || len > 64u * 1024u) {
        fclose(f);
        return -1;
    }
    unsigned char *buf = malloc(len);
    if (!buf || fread(buf, 1, len, f) != len) {
        fclose(f);
        free(buf);
        return -1;
    }
    fclose(f);

    if (fnv1a32(buf, len) != fnv) {
        free(buf);
        return -1;
    }
    g_payload = buf;
    g_payload_len = len;
    return 0;
}

static int module_cb(struct dl_phdr_info *info, size_t size, void *data)
{
    (void)size;
    (void)data;
    const char *name = info->dlpi_name ? info->dlpi_name : "";
    if (strstr(name, DH_MODULE) && info->dlpi_addr) {
        g_module_base = (void *)info->dlpi_addr;
        return 1;
    }
    return 0;
}

/* ---------- 记录对象字段自检 ---------- */

typedef struct {
    unsigned char *data;
    uint32_t *len;
    int ptr_off;
    int len_off;
} rec_fields;

/* 原记录的头部指纹：+0 为 0，+0x18/0x1C/0x20 三个长度字段固定 */
static int looks_like_record(const void *p)
{
    uint32_t v0, tbl, w_end, r_len;
    if (!safe_read32(p, &v0) || v0 != 0)
        return 0;
    if (!safe_read32((const char *)p + 0x18, &tbl) || tbl != DH_ORIG_TBL)
        return 0;
    if (!safe_read32((const char *)p + 0x1C, &w_end) || w_end != DH_ORIG_W_END)
        return 0;
    if (!safe_read32((const char *)p + 0x20, &r_len) || r_len != DH_ORIG_LEN)
        return 0;
    return 1;
}

static int find_fields(const void *self, rec_fields *out)
{
    memset(out, 0, sizeof(*out));
    out->ptr_off = -1;
    out->len_off = -1;

    for (int off = 0; off < 0x100; off += 4) {
        uint32_t w;
        if (!safe_read32((const char *)self + off, &w) || w < 0x1000u)
            continue;
        if (!out->data && looks_like_record((const void *)(uintptr_t)w)) {
            out->data = (unsigned char *)(uintptr_t)w;
            out->ptr_off = off;
        }
    }
    for (int off = 0; off < 0x100; off += 4) {
        uint32_t w;
        if (!safe_read32((const char *)self + off, &w))
            continue;
        if (w == DH_ORIG_LEN && off != out->ptr_off) {
            out->len = (uint32_t *)((char *)self + off);
            out->len_off = off;
            break;
        }
    }
    return out->ptr_off >= 0 ? 0 : -1;
}

static void dump_object(const void *self, int n)
{
    const unsigned char *b = self;
    for (int i = 0; i < n; i += 16) {
        fprintf(stderr, "[dualhud] +%03x:", i);
        for (int j = 0; j < 16; j++)
            fprintf(stderr, " %02x", b[i + j]);
        fprintf(stderr, "\n");
    }
}

/* ---------- hook ---------- */

static unsigned int hook_getresid(const void *self)
{
    unsigned int id = g_orig ? g_orig(self) : 0;

    if (!g_active || id != DH_TARGET_RES_ID)
        return id;

    if (g_probe && g_logged < 2 && self)
        dump_object(self, 0x60);

    rec_fields rf;
    if (find_fields(self, &rf) != 0) {
        if (!g_logged) {
            g_logged = 1;
            fprintf(stderr, "[dualhud] id hit, record fields not located yet\n");
        }
        return id;
    }
    if (!g_logged) {
        g_logged = 1;
        fprintf(stderr, "[dualhud] record: ptr_off=0x%x len_off=0x%x\n", rf.ptr_off, rf.len_off);
    }
    if (g_dry_run)
        return id;

    *(unsigned char **)((char *)self + rf.ptr_off) = g_payload;
    if (rf.len)
        *rf.len = g_payload_len;
    return id;
}

/* ---------- GOT 槽改写 ---------- */

static int patch_slot(uintptr_t addr, void *new_val, void **old_val)
{
    long page = sysconf(_SC_PAGESIZE);
    uintptr_t page_addr = addr & ~(uintptr_t)(page - 1);
    void **slot = (void **)addr;

    *old_val = *slot;
    if (mprotect((void *)page_addr, (size_t)page, PROT_READ | PROT_WRITE) != 0)
        return -1;
    *slot = new_val;
    mprotect((void *)page_addr, (size_t)page, PROT_READ);
    return 0;
}

__attribute__((constructor)) static void dual_hud_init(void)
{
    g_dry_run = getenv("DUALHUD_DRY_RUN") != NULL;
    g_probe = getenv("DUALHUD_PROBE") != NULL;

    if (access(DH_ENABLE_FLAG, F_OK) != 0) {
        fprintf(stderr, "[dualhud] disabled (no %s)\n", DH_ENABLE_FLAG);
        return;
    }

    dl_iterate_phdr(module_cb, NULL);
    if (!g_module_base) {
        fprintf(stderr, "[dualhud] %s not loaded\n", DH_MODULE);
        return;
    }

    const char *payload = getenv("DUALHUD_BIN");
    if (!payload)
        payload = DH_PAYLOAD_PATH;
    if (load_payload(payload) != 0) {
        fprintf(stderr, "[dualhud] payload %s rejected\n", payload);
        return;
    }

    void *old = NULL;
    if (patch_slot((uintptr_t)g_module_base + DH_GETRESID_SLOT,
                   (void *)&hook_getresid, &old) != 0) {
        fprintf(stderr, "[dualhud] patch failed\n");
        return;
    }
    g_orig = (getresid_fn)old;
    g_active = 1;
    fprintf(stderr, "[dualhud] armed id=%#x len=%u dry_run=%d\n",
            DH_TARGET_RES_ID, g_payload_len, g_dry_run);
}
