# CVE-2026-143204 (RebirthRoot UAR) + CVE-2026-145930 (Dirty Wrap) Android build
# Usage: make [target] [NDK=/path] [API=24] [ARCH=arm64]

NDK        ?= $(if $(ANDROID_NDK_HOME),$(ANDROID_NDK_HOME),/opt/android-ndk-r29)
API        ?= 24
ARCH       ?= arm64
BUILD      ?= build
SRC        ?= src

NDK_BIN := $(NDK)/toolchains/llvm/prebuilt/linux-x86_64/bin

ifeq ($(ARCH),arm64)
TRIPLE := aarch64-linux-android$(API)
else ifeq ($(ARCH),arm)
TRIPLE := armv7a-linux-androideabi$(API)
else
$(error ARCH must be "arm64" or "arm")
endif

CC       := $(NDK_BIN)/$(TRIPLE)-clang
OBJCOPY  := $(NDK_BIN)/llvm-objcopy
CFLAGS   ?= -O2 -Wall -Wextra -Wno-unused-parameter -fPIE -fstack-protector-strong -pthread
ifeq ($(DEBUG),1)
CFLAGS   += -g
endif
CFLAGS   += -ffile-prefix-map=$(CURDIR)=. -fmacro-prefix-map=$(CURDIR)=.
CPPFLAGS ?= -Isrc -I$(BUILD)
LDFLAGS  ?= -pie -pthread
LDLIBS   ?= -pthread
HOSTCC   ?= cc
HOST_CFLAGS ?= -O2 -Wall -Wextra -pthread -ffunction-sections -fdata-sections
HOST_LDFLAGS ?= -pthread -Wl,--gc-sections

TOOL_SRC := $(SRC)/tool.c
PROFILE_SRC := $(SRC)/profile.c
DIRTYWRAP_SRC := $(SRC)/dirtywrap.c
UAR_SRC := $(SRC)/uar_stage.c
ROOT_SRC := $(SRC)/root_payload.c
SRC_HDRS := $(wildcard $(SRC)/*.h)
TOOL := $(BUILD)/tool
ROOT_PAYLOAD := $(BUILD)/root_payload
PAYLOAD_BIN := $(BUILD)/dw_payload.bin
PAYLOAD_HDR := $(BUILD)/dw_payload.h
TOOL_OBJS := $(BUILD)/tool.o $(BUILD)/profile.o $(BUILD)/dirtywrap.o $(BUILD)/uar.o

.DELETE_ON_ERROR:
.PHONY: all tool root_payload test-host probe logs clean help

all: tool root_payload

$(BUILD):
	@mkdir -p $@

$(PAYLOAD_BIN): $(SRC)/dw_payload.S | $(BUILD)
	$(CC) -c -o $(BUILD)/dw_payload.o $<
	$(OBJCOPY) -O binary --only-section=.text $(BUILD)/dw_payload.o $@

$(PAYLOAD_HDR): $(PAYLOAD_BIN)
	od -An -v -tu1 $< | awk 'BEGIN{print "static const unsigned char dw_payload[] = {"} {for(i=1;i<=NF;i++) printf "%s,", $$i} END{print "};"}' > $@

$(BUILD)/tool.o: $(TOOL_SRC) $(SRC_HDRS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(BUILD)/profile.o: $(PROFILE_SRC) $(SRC_HDRS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(BUILD)/dirtywrap.o: $(DIRTYWRAP_SRC) $(SRC_HDRS) $(PAYLOAD_HDR) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(BUILD)/uar.o: $(UAR_SRC) $(SRC)/uar_race.c $(SRC_HDRS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(TOOL): $(TOOL_OBJS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

tool: $(TOOL)

$(ROOT_PAYLOAD): $(ROOT_SRC) $(SRC_HDRS) | $(BUILD)
	$(CC) -O2 -static -s -Wall -o $@ $<

root_payload: $(ROOT_PAYLOAD)

$(BUILD)/old_send_test: tests/old_send_test.c $(SRC)/uar_race.c $(SRC_HDRS) | $(BUILD)
	$(HOSTCC) -Isrc $(HOST_CFLAGS) -o $@ tests/old_send_test.c $(HOST_LDFLAGS)

test-host: $(BUILD)/old_send_test
	$<

probe: tool

logs:
	@mkdir -p logs
	$(ADB) logcat -d -b all -v threadtime > logs/logcat-$$(date +%Y%m%d-%H%M%S).log
	-$(ADB) shell dmesg > logs/dmesg-$$(date +%Y%m%d-%H%M%S).log

clean:
	rm -rf $(BUILD)

help:
	@echo "Usage: make [target] [NDK=...] [API=...] [ARCH=...]"
	@echo "Targets: all/tool  root_payload  logs  clean"
