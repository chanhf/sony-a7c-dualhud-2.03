# 在 Linux / WSL 里用：make -C build
# 与 build.ps1 等价，只是给惯用 make 的环境用。

CC      ?= arm-none-linux-gnueabihf-gcc
ROOT    := ..
SRC     := $(ROOT)/src
OUT     := out
TARGET  := $(OUT)/dual_hud_a7c.so

CFLAGS  := -Os -fPIC -march=armv7-a -mfpu=vfpv3-d16 -mfloat-abi=hard \
           -fno-stack-protector -fno-common -Wall -Wextra -I$(SRC)
LDFLAGS := -shared -Wl,-soname,dual_hud_a7c.so

.PHONY: all offsets clean check
all: $(TARGET)

offsets: $(SRC)/dual_hud_offsets.h

$(SRC)/dual_hud_offsets.h: $(ROOT)/offsets/a7c-203.json $(ROOT)/tools/gen_offsets.py
	python3 $(ROOT)/tools/gen_offsets.py --json $< --out $@

$(TARGET): $(SRC)/dual_hud_a7c.c $(SRC)/dual_hud_offsets.h | $(OUT)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(SRC)/dual_hud_a7c.c
	$(MAKE) check

$(OUT):
	mkdir -p $(OUT)

check:
	@readelf -d $(TARGET) | grep -i textrel && echo "!! 有 TEXTREL，不可用" || echo "ok: 无 TEXTREL"
	@readelf -h $(TARGET) | grep Flags

clean:
	rm -rf $(OUT)
