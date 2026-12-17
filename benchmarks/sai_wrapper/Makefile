CC ?= gcc
CFLAGS := -std=gnu11 -O2 -Wall -Wextra -fPIC -shared
LDFLAGS := -ldl -lpthread

TARGET := libsai_fault.so
SRC := libsai_fault.c

.PHONY: all clean check-abi test-sonic-vs

all: $(TARGET) check-abi

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# Verify no GLIBC symbol version exceeds Debian 12 SONiC-vs (GLIBC 2.36)
check-abi: $(TARGET)
	@echo "=== Checking dynamic GLIBC symbol versions in $(TARGET) ==="
	@objdump -T $(TARGET) | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -Vu
	@bad=$$(objdump -T $(TARGET) | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | awk -F'[_.]' '($$2 > 2) || ($$2 == 2 && $$3 > 36) {print}' | sort -u); \
	if [ -n "$$bad" ]; then \
		echo "ERROR: Symbol requires GLIBC > 2.36 (incompatible with SONiC-vs Debian 12): $$bad"; \
		exit 1; \
	fi
	@echo "OK: All GLIBC symbol versions <= 2.36 (SONiC-vs Debian 12 compatible)"

test-sonic-vs: $(TARGET)
	docker run --rm \
		-v $(CURDIR):/opt/sai_wrapper:ro \
		-e LD_PRELOAD=/opt/sai_wrapper/$(TARGET) \
		--entrypoint python3 \
		docker-sonic-vs:pinned /opt/sai_wrapper/test_wrapper.py

clean:
	rm -f $(TARGET)
