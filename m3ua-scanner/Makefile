# Compiler and flags
CC = gcc
CFLAGS = -Wall -Wextra -std=gnu99 -g -fPIC -pthread
LDFLAGS = -losmo-sigtran -losmocore -ltalloc -lsctp -lpthread

# Include directories (add more if needed)
INCLUDES = -I/usr/include -I/usr/local/include

# Source files
SRCDIR = src
SOURCES = $(SRCDIR)/scanner_main.c $(SRCDIR)/m3ua_discovery.c $(SRCDIR)/interactive_cli.c
OBJECTS = $(SOURCES:.c=.o)

# Target executable
TARGET = m3ua-scanner

# Default target
all: $(TARGET)

# Main target linking
$(TARGET): $(OBJECTS)
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJECTS) $(LDFLAGS)

# Compilation rules for object files
$(SRCDIR)/scanner_main.o: $(SRCDIR)/scanner_main.c $(SRCDIR)/m3ua_discovery.h $(SRCDIR)/interactive_cli.h
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

$(SRCDIR)/m3ua_discovery.o: $(SRCDIR)/m3ua_discovery.c $(SRCDIR)/m3ua_discovery.h
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

$(SRCDIR)/interactive_cli.o: $(SRCDIR)/interactive_cli.c $(SRCDIR)/interactive_cli.h $(SRCDIR)/m3ua_discovery.h
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Clean target
clean:
	rm -f $(OBJECTS) $(TARGET)

# Install target (optional)
install: $(TARGET)
	cp $(TARGET) /usr/local/bin/

# Phony targets
.PHONY: all clean install

