# POORIA Network build

CC      ?= gcc
AR      ?= ar
PYTHON  ?= python3
POR     ?= por

BUILD_DIR := build
INC_DIR   := include
SRC_DIR   := src
TEST_DIR  := tests
BENCH_DIR := bench

UNAME_S := $(shell uname -s 2>/dev/null)
CFLAGS  ?= -std=c11 -O2 -g -Wall -Wextra -Wpedantic -Wshadow -Wformat=2
override CFLAGS  += -I$(INC_DIR) -pthread -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE
override LDFLAGS += -pthread -lm

ifeq ($(UNAME_S),Darwin)
  SHLIB_EXT := dylib
  SHLIB_FLAGS := -dynamiclib -install_name @rpath/libpoorianet.dylib
  override CFLAGS += -D_DARWIN_C_SOURCE
else
  SHLIB_EXT := so
  SHLIB_FLAGS := -shared -Wl,-soname,libpoorianet.so
  override LDFLAGS += -ldl
endif

# OpenSSL detection: link directly if dev headers exist, else use dlopen ABI on OpenSSL 3.x.
USE_OPENSSL ?= auto
ifeq ($(USE_OPENSSL),1)
  OPENSSL_LINK := 1
else ifeq ($(USE_OPENSSL),0)
  OPENSSL_LINK := 0
else
  HAVE_SSL_H := $(shell printf '#include <openssl/ssl.h>\n' | $(CC) -x c -E - >/dev/null 2>&1 && echo yes || echo no)
  ifeq ($(HAVE_SSL_H),yes)
    OPENSSL_LINK := 1
  else
    OPENSSL_LINK := 0
  endif
endif

ifeq ($(OPENSSL_LINK),1)
  override CFLAGS  += -DPOORIA_TLS_LINK_OPENSSL=1
  OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
  OPENSSL_LIBS   := $(shell pkg-config --libs openssl 2>/dev/null)
  ifeq ($(OPENSSL_LIBS),)
    OPENSSL_LIBS := -lssl -lcrypto
  endif
  override CFLAGS  += $(OPENSSL_CFLAGS)
  override LDFLAGS += $(OPENSSL_LIBS)
endif

LIB_SRCS := \
  $(SRC_DIR)/pn_time.c \
  $(SRC_DIR)/pn_buffer.c \
  $(SRC_DIR)/pn_json.c \
  $(SRC_DIR)/pn_binary.c \
  $(SRC_DIR)/pn_socket.c \
  $(SRC_DIR)/pn_tls_openssl.c \
  $(SRC_DIR)/pn_loop.c \
  $(SRC_DIR)/pn_ratelimit.c \
  $(SRC_DIR)/pn_diag.c \
  $(SRC_DIR)/pn_pool.c \
  $(SRC_DIR)/pn_stream.c \
  $(SRC_DIR)/pn_http.c \
  $(SRC_DIR)/pn_ws.c \
  $(SRC_DIR)/pn_rpc.c \
  $(SRC_DIR)/pn_discovery.c \
  $(SRC_DIR)/pn_filetransfer.c \
  $(SRC_DIR)/pn_multiplayer.c \
  $(SRC_DIR)/pn_server.c

LIB_OBJS   := $(patsubst $(SRC_DIR)/%.c,$(BUILD_DIR)/obj/%.o,$(LIB_SRCS))
STATIC_LIB := $(BUILD_DIR)/libpoorianet.a
SHARED_LIB := $(BUILD_DIR)/libpoorianet.$(SHLIB_EXT)
CLI_BIN    := $(BUILD_DIR)/poorianet

TEST_BINS  := $(BUILD_DIR)/test_core $(BUILD_DIR)/test_net $(BUILD_DIR)/test_proto
BENCH_BIN  := $(BUILD_DIR)/bench_net
EX_BINS    := \
  $(BUILD_DIR)/ex_http_client \
  $(BUILD_DIR)/ex_chat_server \
  $(BUILD_DIR)/ex_chat_client \
  $(BUILD_DIR)/ex_multiplayer \
  $(BUILD_DIR)/ex_file_transfer

.PHONY: all lib cli examples tests test bench check-por sanitize clean info

all: lib cli examples

info:
	@echo "OS=$(UNAME_S) CC=$(CC) OPENSSL_LINK=$(OPENSSL_LINK)"

$(BUILD_DIR)/obj:
	@mkdir -p $(BUILD_DIR)/obj

$(BUILD_DIR)/obj/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)/obj
	$(CC) $(CFLAGS) -fPIC -c $< -o $@

$(STATIC_LIB): $(LIB_OBJS)
	$(AR) rcs $@ $^

$(SHARED_LIB): $(LIB_OBJS)
	$(CC) $(SHLIB_FLAGS) -o $@ $^ $(LDFLAGS)

lib: $(STATIC_LIB) $(SHARED_LIB)

cli: $(CLI_BIN)

$(CLI_BIN): $(SRC_DIR)/pn_cli.c $(STATIC_LIB)
	$(CC) $(CFLAGS) -o $@ $< $(STATIC_LIB) $(LDFLAGS)

examples: $(EX_BINS)

$(BUILD_DIR)/ex_http_client: examples/http_client/main.c $(STATIC_LIB)
	$(CC) $(CFLAGS) -o $@ $< $(STATIC_LIB) $(LDFLAGS)

$(BUILD_DIR)/ex_chat_server: examples/chat/server.c $(STATIC_LIB)
	$(CC) $(CFLAGS) -o $@ $< $(STATIC_LIB) $(LDFLAGS)

$(BUILD_DIR)/ex_chat_client: examples/chat/client.c $(STATIC_LIB)
	$(CC) $(CFLAGS) -o $@ $< $(STATIC_LIB) $(LDFLAGS)

$(BUILD_DIR)/ex_multiplayer: examples/multiplayer/main.c $(STATIC_LIB)
	$(CC) $(CFLAGS) -o $@ $< $(STATIC_LIB) $(LDFLAGS)

$(BUILD_DIR)/ex_file_transfer: examples/file_transfer/main.c $(STATIC_LIB)
	$(CC) $(CFLAGS) -o $@ $< $(STATIC_LIB) $(LDFLAGS)

tests: $(TEST_BINS)

$(BUILD_DIR)/test_core: $(TEST_DIR)/test_core.c $(STATIC_LIB)
	$(CC) $(CFLAGS) -o $@ $< $(STATIC_LIB) $(LDFLAGS)

$(BUILD_DIR)/test_net: $(TEST_DIR)/test_net.c $(STATIC_LIB)
	$(CC) $(CFLAGS) -o $@ $< $(STATIC_LIB) $(LDFLAGS)

$(BUILD_DIR)/test_proto: $(TEST_DIR)/test_proto.c $(STATIC_LIB)
	$(CC) $(CFLAGS) -o $@ $< $(STATIC_LIB) $(LDFLAGS)

test: all tests
	POR="$(POR)" bash $(TEST_DIR)/run_tests.sh

check-por:
	@if command -v $(POR) >/dev/null 2>&1 || [ -x "$(POR)" ]; then \
	  echo "Checking POORIA modules with $(POR)..."; \
	  $(POR) run $(TEST_DIR)/test_por_suite.pooria; \
	  $(POR) run examples/pooria/rpc_demo.pooria; \
	  $(POR) run examples/pooria/integrations_demo.pooria; \
	else \
	  echo "SKIP: POORIA compiler '$(POR)' not found (set POR=/path/to/por)"; \
	fi

$(BENCH_BIN): $(BENCH_DIR)/bench_net.c $(STATIC_LIB)
	$(CC) $(CFLAGS) -o $@ $< $(STATIC_LIB) $(LDFLAGS)

bench: $(BENCH_BIN)
	$(BENCH_BIN)

sanitize:
	$(MAKE) clean
	$(MAKE) CFLAGS="-std=c11 -O1 -g -Wall -Wextra -Wpedantic -fsanitize=address,undefined -fno-omit-frame-pointer" LDFLAGS="-pthread -lm -ldl -fsanitize=address,undefined" test

clean:
	rm -rf $(BUILD_DIR) tests/tmp
