FW := ../../firmware/esp32s3_gateway/main
CC ?= gcc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra

flow_replay: flow_replay.c $(FW)/packet_parser.c $(FW)/flow_table.c $(FW)/flow_table.h
	$(CC) $(CFLAGS) -I$(FW) -o $@ flow_replay.c $(FW)/packet_parser.c $(FW)/flow_table.c

clean:
	rm -f flow_replay flow_replay.exe

.PHONY: clean
