# Host build of the detection core: unit tests + pcap replay tool.
#   make check     build everything with ASan/UBSan and run all tests
#   make replay    build ./pcap_replay only (optimised, no sanitizers)

CORE    := ../../components/wids_core
SRCS    := $(CORE)/wids_frame.c $(CORE)/wids_aptable.c $(CORE)/wids_detector.c $(CORE)/wids_json.c
CC      ?= cc
WARN    := -std=c11 -Wall -Wextra -Wshadow -Wconversion -Wno-sign-conversion -Werror
INC     := -I$(CORE)/include -I../../tools
SAN     := -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer

all: test_core test_nmea test_ble test_zb test_ir pcap_replay_san make_fixtures

test_core: test_core.c $(SRCS)
	$(CC) $(WARN) $(SAN) $(INC) -o $@ $^

test_nmea: test_nmea.c $(CORE)/wids_nmea.c
	$(CC) $(WARN) $(SAN) $(INC) -o $@ $^ -lm

test_ble: test_ble.c $(CORE)/wids_ble.c
	$(CC) $(WARN) $(SAN) $(INC) -o $@ $^ -lm

test_zb: test_zb.c $(CORE)/wids_zb.c
	$(CC) $(WARN) $(SAN) $(INC) -o $@ $^

test_ir: test_ir.c $(CORE)/wids_ir.c
	$(CC) $(WARN) $(SAN) $(INC) -o $@ $^

pcap_replay_san: ../../tools/pcap_replay.c $(SRCS)
	$(CC) $(WARN) $(SAN) $(INC) -o $@ $^

make_fixtures: make_fixtures.c
	$(CC) $(WARN) -O1 -o $@ $^

replay: ../../tools/pcap_replay.c $(SRCS)
	$(CC) $(WARN) -O2 $(INC) -o pcap_replay $^

check: all
	./test_core
	./test_nmea
	./test_ble
	./test_zb
	./test_ir
	./make_fixtures
	@echo "--- replay: benign (expect burst, no attack)"
	./pcap_replay_san fixture_benign.pcap | tee out_benign.txt
	grep -q '"ev":"burst"' out_benign.txt
	! grep -q '"ev":"attack_start"' out_benign.txt
	@echo "--- replay: flood (expect attack_start ... attack_end)"
	./pcap_replay_san fixture_flood.pcap | tee out_flood.txt
	grep -q '"ev":"attack_start"' out_flood.txt
	grep -q '"ev":"attack_end"' out_flood.txt
	@echo "--- replay: radiotap + FCS (expect same detection, channel 6 from radiotap)"
	./pcap_replay_san --channel 1 fixture_radiotap.pcap | tee out_rt.txt
	grep -q '"ev":"attack_start".*"ch":6' out_rt.txt
	grep -q 'rssi_mismatch' out_rt.txt
	@echo "ALL HOST CHECKS PASSED"

clean:
	rm -f test_core test_nmea test_ble test_zb test_ir pcap_replay pcap_replay_san make_fixtures *.pcap out_*.txt

.PHONY: all check clean replay
