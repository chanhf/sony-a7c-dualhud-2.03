# 10 - 修正：getResID 一直都在，之前认错了靶子

> 2026-12-11。本篇推翻 `docs/06` 与 `docs/09` 的核心判断，并解释 B33 的崩溃机制。
> 结论优先级：本文 > `docs/09` > `docs/06`。

## 1. 三个同名函数，之前只找到一个

`libObj.so` 的 `.dynsym` 里有三个 `getResID`，语义完全不同：

| 符号 | 地址 | 大小 | 性质 |
|---|---|---|---|
| `libra::RecordPtr::getResID() const` | `0x00861120`（`st_value=0x00861121`，Thumb 位） | 24 B | **真函数，上游 hook 的就是它** |
| `libra::ImageData::getResID() const` | `0x0085a95a` | 32 B | 真函数，图像属性用 |
| `ux::wgtlay::LayoutConverter::getResID(u16, u32&)` | `0x005eec60` | 8 B | **桩：`movs r0,#0; pop {r7,pc}`，恒 0** |

之前 hook `0x00861120` 后看到 6790 次/5 秒、抓到的 `this` 是个每帧小对象，就判成"高频属性访问器、选错靶子"（B21/B23）。**判断错了**：那 24 字节的符号名就是 `_ZNK5libra9RecordPtr8getResIDEv`，我们挂的正是上游那个函数；看到的小对象是 `RecordPtr` 本身，它确实很小，"不含记录"是正常的——记录在它指向的地方，不在它身上。

真正少做的一件事是：**没有按调用者过滤**。

## 2. 上游的 hook 到底做了什么

`D:\fw203\ref\_a7r3a\dual\a7r3_dual_hud.c`：

```c
static unsigned dual_get_res_id_hook(void *rec_ptr)
{
    unsigned long lr = (unsigned long)__builtin_return_address(0);
    unsigned res_id = g_real_get_res_id(rec_ptr);      // 先调原函数

    if (res_id == RES_ID_LEVEL_OUTER &&                 // == 0x02008029
        (lr & ~1UL) == (g_obj_base + LIBOBJ_PARSER_CALL_RET) &&   // ← 只认解析器那一路
        rec_ptr != NULL) {
        void *orig_w0 = *(void *const *)rec_ptr;        // 原数据指针
        /* 记入 g_saved_recs[] 以便 dtor 还原 */
        *(const void **)rec_ptr = &g_dual_level_rec;    // 换成自己的合并记录
    }
    return res_id;                                      // 返回值不变
}
```

三条关键设计：

1. **返回值绝不改**——改的是 `RecordPtr` 对象首字（记录数据指针）。身份不变，故无类型混淆。
2. **按 `lr` 门控**——只在版式解析器调用时生效。没有这一层，就会在每帧上千次无关查询里乱改，行为不可预期。
3. **`dtor` 里还原**——`RecordPtr` 对象会被复用，不还原就会把"合并记录"带到别的资源查询上。

## 3. B33 为什么必然崩

E1 改的是 `viewUnified2.so` 里两个虚表槽位（`.data.rel.ro` 各被唯一引用一次、零 `bl` 直接调用，已由 `tools/refs_to.py` 证实），那是**对象身份 getter**。让水平仪对象自称 `0x2a`，下游按直方图类型解释它 → 类型混淆 → 崩溃。它与上游"换记录指针"是两件完全不同的事，风险等级不可类比。

## 4. 版本 id 与槽号的关系（新证据）

`.data.rel.ro` 里每个版式虚表块（间隔约 `0xB0`）中，有两个相邻槽位返回同一个常量：

| 虚表位置 | 常量 | 槽号 |
|---|---|---|
| `0xb125ac` / `0xb125b0` | `0x02008029` | `0x29` |
| `0xb1265c` / `0xb12660` | `0x02008054` | `0x54` |
| `0xb1244c` | `0x0200802a` | `0x2a` |

**低字节 == uxc 槽号**。故 `0x02008000` 是族基址，`& 0xFF` 即槽索引——"id → 记录"的映射在代码中确实存在，只是入口不是那个虚 getter。

## 5. A7C 上的对应物与下一步

A7C 缺的是 `getResID(rec_ptr)` 那个"可换记录"的上游前提（上游自带 payload 记录），但**不缺机制**：

- 靶子：`libra::RecordPtr::getResID()` `0x00861120`，24 B，`libObj.so`
- 门控：本机自己的"解析器调用点" `lr`（需实测获得，不可照抄 A7R3 的偏移）
- 载荷：不需要自己造记录 —— **0x2a 记录严格包含 0x29 的全部 40 个控件，只多 2 个**（`docs/09` 已逐字节核过）。理论上把 `RecordPtr` 首字指向 0x2a 的记录数据，即可得到"水平仪 + 直方图"同屏，且 id 仍是 0x29，不触发类型混淆。

必须先实测确认的两件事（都靠一次观测型探针）：

1. `res_id == 0x02008029` 时，`lr` 有几种取值、哪个是解析器
2. `rec_ptr` 首字指向的数据里，`+0x1C w_end` / `+0x20 r_len` 是否等于 `0x9a0` / `0xae1`（0x29 记录），以及能否在内存中找到 `w_end=0x9ff` / `r_len=0xb4c` 的 0x2a 记录

## 6. 未验证 / 风险

- 探针只做记录（计数 + lr + 指针），不改任何数据；但它是**代码注入**，需用户逐次确认。
- 记录在内存中的实际布局是否与 uxc 文件一致，尚未验证。
- 0x2a 记录是否已被加载进内存（若该槽按需加载，则可能尚未解析）。
