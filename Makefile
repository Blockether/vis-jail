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
HEADERS := $(if $(filter $(BUILD),$(ARTIFACT_DIRECTORY)),.,$(ARTIFACT_DIRECTORY))
ifeq ($(UNAME),Darwin)
LIB := libvisjail.dylib
else
LIB := libvisjail.so
endif

.PHONY: all test test-artifact
all: $(BUILD)/$(LIB)

$(BUILD)/$(LIB): visjail.c visjail.h capabilities.c network_bridge.c network_bridge.h landlock_jail.c landlock_jail.h build.sh namespace_plan.h namespace_run.c namespace_run.h close_interval.h exports.map
	bash build.sh "$(BUILD)"

test: all
	$(MAKE) test-artifact
ifeq ($(UNAME),Darwin)
test-artifact: test-sweep-faults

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
test-artifact: test-landlock test-plan test-close
.PHONY: test-close
test-close:
	mkdir -p "$(BUILD)"
	$(CC) $(CFLAGS) -std=gnu11 -O2 -Wall -Wextra -Werror -I. tests/close_fds.c namespace_run.c -o "$(BUILD)/test-close"
	"$(BUILD)/test-close"
	$(CC) $(CFLAGS) -std=gnu11 -O2 -Wall -Wextra -Werror -DVIS_TEST_PROC_FDS -I. tests/close_fds.c namespace_run.c -o "$(BUILD)/test-close-proc"
	"$(BUILD)/test-close-proc"
.PHONY: test-plan
test-plan: test_plan.c namespace_plan.h
	mkdir -p "$(BUILD)"
	$(CC) $(CFLAGS) -std=c11 -Wall -Wextra -Werror -I. $< -o "$(BUILD)/test-plan"
	"$(BUILD)/test-plan"
test-landlock: tests/landlock.c
	mkdir -p "$(BUILD)"
	$(CC) $(CFLAGS) -std=c11 -Wall -Wextra -Werror -I"$(HEADERS)" $< \
	  -L"$(ARTIFACT_DIRECTORY)" -Wl,-rpath,"$(abspath $(ARTIFACT_DIRECTORY))" -lvisjail -o "$(BUILD)/test-landlock"
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; mkdir "$$tmp/work"; touch "$$tmp/outside"; \
	  "$(BUILD)/test-landlock" "$$(cd "$$tmp/work" && pwd -P)" "$(abspath $(ARTIFACT_DIRECTORY))"
endif

test-artifact: tests/unix.c
	cmp visjail.h "$(HEADERS)/visjail.h"
ifeq ($(UNAME),Linux)
	mkdir -p "$(BUILD)/unix"
	cp "$(ARTIFACT_DIRECTORY)/$(LIB)" "$(BUILD)/unix/$(LIB)"
	$(CC) $(CFLAGS) -std=c11 -Wall -Wextra -Werror -DVIS_TEST_THREAD_LAUNCH -pthread -I"$(HEADERS)" $< \
	  -L"$(BUILD)/unix" -Wl,-rpath,'$$ORIGIN' -lvisjail -o "$(BUILD)/unix/test-unix"
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; "$(BUILD)/unix/test-unix" "$$(cd "$$tmp" && pwd -P)"
else
	mkdir -p "$(BUILD)"
	$(CC) $(CFLAGS) -std=c11 -Wall -Wextra -Werror -I"$(HEADERS)" $< \
	  -L"$(ARTIFACT_DIRECTORY)" -Wl,-rpath,"$(abspath $(ARTIFACT_DIRECTORY))" -lvisjail -o "$(BUILD)/test-unix"
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; "$(BUILD)/test-unix" "$$(cd "$$tmp" && pwd -P)"
endif
endif
