ifeq ($(OS),Windows_NT)
.PHONY: all test
all:
	pwsh -NoProfile -File build.ps1
test:
	pwsh -NoProfile -File test.ps1
else
UNAME := $(shell uname -s)
BUILD := build
ARTIFACT_DIRECTORY ?= $(BUILD)
ifeq ($(UNAME),Darwin)
LIB := libvisjail.dylib
else
LIB := libvisjail.so
endif

.PHONY: all test test-artifact
all: $(BUILD)/$(LIB)

$(BUILD)/$(LIB): visjail.c visjail.h capabilities.c network_bridge.c network_bridge.h build.sh .bubblewrap-version exports.map bubblewrap_entry.h
	bash build.sh "$(BUILD)"

test: all
	$(MAKE) test-artifact

test-artifact: tests/unix.c
	mkdir -p "$(BUILD)"
	$(CC) $(CFLAGS) -std=c11 -Wall -Wextra -Werror -I. $< \
	  -L"$(ARTIFACT_DIRECTORY)" -Wl,-rpath,"$(abspath $(ARTIFACT_DIRECTORY))" -lvisjail -o "$(BUILD)/test-unix"
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; "$(BUILD)/test-unix" "$$(cd "$$tmp" && pwd -P)"
endif
