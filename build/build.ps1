# 交叉编译 dual_hud_a7c.so（A7C：32 位 ARMv7-A / 硬浮点 / glibc）
#
# 需要 ARM 官方工具链的 arm-none-linux-gnueabihf-gcc：
#   https://developer.arm.com/downloads/-/arm-gnu-toolchain-downloads
# 解压后把 bin 目录传给 -Toolchain，例如：
#   .\build.ps1 -Toolchain D:\toolchains\arm-gnu\bin

param(
    [string]$Toolchain = "",
    [string]$Out = "",
    [switch]$KeepAsm
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root "src"
$outDir = if ($Out) { $Out } else { Join-Path $root "build\out" }

function Find-Gcc([string]$hint) {
    if ($hint) {
        $p = Join-Path $hint "arm-none-linux-gnueabihf-gcc.exe"
        if (Test-Path -LiteralPath $p) { return $p }
        throw "找不到 $p"
    }
    foreach ($name in @(
        "arm-none-linux-gnueabihf-gcc.exe",
        "arm-linux-gnueabihf-gcc.exe",
        "arm-none-linux-gnueabihf-gcc")) {
        $c = Get-Command $name -ErrorAction SilentlyContinue
        if ($c) { return $c.Source }
    }
    throw "本机没有 ARM 交叉编译器。先跑到 build\fetch_toolchain.ps1 看说明，或用 -Toolchain 指定 bin 目录。"
}

$gcc = Find-Gcc $Toolchain
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

Write-Output "== 生成偏移头"
& python (Join-Path $root "tools\gen_offsets.py") `
    --json (Join-Path $root "offsets\a7c-203.json") `
    --out (Join-Path $src "dual_hud_offsets.h")

$lib = Join-Path $outDir "dual_hud_a7c.so"
$args = @(
    "-Os", "-fPIC", "-shared",
    "-march=armv7-a", "-mfpu=vfpv3-d16", "-mfloat-abi=hard",
    "-fno-stack-protector", "-fno-common",
    "-Wall", "-Wextra",
    "-I", $src,
    "-Wl,-soname,dual_hud_a7c.so",
    "-o", $lib,
    (Join-Path $src "dual_hud_a7c.c")
)
if ($KeepAsm) { $args = @("-S") + $args }

Write-Output "== 编译"
& $gcc @args
if ($LASTEXITCODE -ne 0) { throw "编译失败" }

if (-not $KeepAsm) {
    $readelf = Join-Path (Split-Path -Parent $gcc) "arm-none-linux-gnueabihf-readelf.exe"
    if (-not (Test-Path -LiteralPath $readelf)) {
        $readelf = Join-Path (Split-Path -Parent $gcc) "arm-linux-gnueabihf-readelf.exe"
    }
    if (Test-Path -LiteralPath $readelf) {
        Write-Output "== ABI 自检"
        & $readelf -d $lib | Select-String -Pattern "TEXTREL|SONAME|NEEDED"
        $und = & $readelf -sW --dyn-syms $lib | Select-String -Pattern " UND "
        Write-Output ("   未定义符号 {0} 个（应只有 libc 的 dl_iterate_phdr / mprotect / fopen 等）" -f $und.Count)
    }
    $size = (Get-Item -LiteralPath $lib).Length
    Write-Output ("== 产物 {0}  ({1} B)" -f $lib, $size)
}
