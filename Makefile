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

$(BUILD)/$(LIB): visjail.c visjail.h capabilities.c network_bridge.c network_bridge.h landlock_jail.c landlock_jail.h build.sh .bubblewrap-version exports.map bubblewrap_entry.h
	bash build.sh "$(BUILD)"

test: all
	$(MAKE) test-artifact
ifeq ($(UNAME),Darwin)
	$(MAKE) test-sweep-faults

.PHONY: test-sweep-faults
test-sweep-faults:
	mkdir -p "$(BUILD)"
	$(CC) $(CFLAGS) -Wall -Wextra -Werror -Wno-deprecated-declarations \
	  -Dproc_listallpids=visjail_test_list_pids -Dcalloc=visjail_test_calloc \
	  -c visjail.c -o "$(BUILD)/visjail-sweep-faults.o"
	$(CC) $(CFLAGS) -std=c11 -Wall -Wextra -Werror -I. -DVISJAIL_TEST_SWEEP_FAULTS \
	  tests/unix.c capabilities.c "$(BUILD)/visjail-sweep-faults.o" \
	  -lsandbox -lutil -o "$(BUILD)/test-sweep-faults"
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; "$(BUILD)/test-sweep-faults" "$$(cd "$$tmp" && pwd -P)"
endif

ifeq ($(UNAME),Linux)
.PHONY: test-landlock
test-artifact: test-landlock
test-landlock: tests/landlock.c
	mkdir -p "$(BUILD)"
	$(CC) $(CFLAGS) -std=c11 -Wall -Wextra -Werror -I. $< \
	  -L"$(ARTIFACT_DIRECTORY)" -Wl,-rpath,"$(abspath $(ARTIFACT_DIRECTORY))" -lvisjail -o "$(BUILD)/test-landlock"
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; mkdir "$$tmp/work"; touch "$$tmp/outside"; \
	  "$(BUILD)/test-landlock" "$$tmp/work" "$(abspath $(ARTIFACT_DIRECTORY))"
endif

test-artifact: tests/unix.c
	mkdir -p "$(BUILD)"
	$(CC) $(CFLAGS) -std=c11 -Wall -Wextra -Werror -I. $< \
	  -L"$(ARTIFACT_DIRECTORY)" -Wl,-rpath,"$(abspath $(ARTIFACT_DIRECTORY))" -lvisjail -o "$(BUILD)/test-unix"
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; "$(BUILD)/test-unix" "$$(cd "$$tmp" && pwd -P)"
endif
