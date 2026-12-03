CC      ?= gcc
CFLAGS  ?= -O2 -fPIC -Wall -Wextra -std=c11 -I/usr/local/include
# 注意：源文件/目标文件必须排在 -lgmssl 之前，否则 Ubuntu 默认的 --as-needed 会把库丢掉
LDFLAGS ?= -shared -L/usr/local/lib -lgmssl -Wl,-rpath,/usr/local/lib -Wl,--no-undefined

all: gmssl_shim.so

gmssl_shim.so: gmssl_shim.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f gmssl_shim.so

.PHONY: all clean