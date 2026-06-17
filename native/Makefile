CC      ?= gcc
CFLAGS  ?= -O2 -Wall
TARGET  ?= client_patcher

$(TARGET): patch_client.c
	$(CC) $(CFLAGS) -o $(TARGET) patch_client.c

clean:
	rm -f $(TARGET) $(TARGET).exe *.o

.PHONY: clean
