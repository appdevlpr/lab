# Makefile
CC = gcc
CFLAGS = -Wall -Wextra -std=gnu99 -g -fPIC
LDFLAGS = -losmo-sigtran -losmo-netif -ltalloc -lsctp -lssl -lcrypto

# Installation paths (adjust as needed)
OSMO_PREFIX = /usr/local
OSMO_INCLUDE = $(OSMO_PREFIX)/include
OSMO_LIB = $(OSMO_PREFIX)/lib

CFLAGS += -I$(OSMO_INCLUDE)
LDFLAGS += -L$(OSMO_LIB)

TARGET = real_m3ua_scanner
SOURCES = real_m3ua_scanner.c

all: $(TARGET)

$(TARGET): $(SOURCES)
	$(CC) $(CFLAGS) -o $(TARGET) $(SOURCES) $(LDFLAGS)

install: $(TARGET)
	cp $(TARGET) /usr/local/bin/

clean:
	rm -f $(TARGET)

.PHONY: all clean install

