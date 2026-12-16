# 交叉编译器获取说明
#
# 本机（Windows）目前没有 ARM 交叉编译器，所以 src/dual_hud_a7c.c 只做到「写完、审过」，
# 没有编译产物。三种取法，任选其一：

# 方案 A：ARM 官方 GNU 工具链（推荐）
#   下载页：https://developer.arm.com/downloads/-/arm-gnu-toolchain-downloads
#   选 "AArch32 bare-metal target (arm-none-eabi)" 不对，要选 **AArch32 GNU/Linux**
#   即文件名形如 arm-gnu-toolchain-<ver>-mingw-w64-i686-arm-none-linux-gnueabihf.zip
#   解压后：
#     .\build.ps1 -Toolchain "D:\toolchains\arm-gnu\bin"

# 方案 B：MSYS2 / mingw 里装 arm-linux-gnueabihf 工具链
#   pacman -S mingw-w64-x86_64-arm-none-linux-gnueabihf-gcc
#   然后 .\build.ps1 直接跑（脚本会从 PATH 里找）

# 方案 C：在 WSL/Ubuntu 里编
#   sudo apt install gcc-arm-linux-gnueabihf
#   make -C build            # 用同目录的 Makefile
#   产物在 build/out/dual_hud_a7c.so

# 校验 ABI（不管哪种方案，编完都跑一遍）
#   arm-none-linux-gnueabihf-readelf -d dual_hud_a7c.so | grep -i textrel   # 应为空
#   arm-none-linux-gnueabihf-readelf -h dual_hud_a7c.so | grep Flags        # 应为 hard-float
