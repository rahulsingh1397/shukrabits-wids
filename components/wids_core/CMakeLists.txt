# Pure-C detection core. No ESP-IDF dependencies on purpose: the same sources
# are compiled by test/host/Makefile for unit tests and pcap replay on a PC.
idf_component_register(SRCS "wids_frame.c" "wids_aptable.c" "wids_detector.c" "wids_json.c"
                       "wids_nmea.c" "wids_ble.c" "wids_zb.c" "wids_ir.c"
                       INCLUDE_DIRS "include")

# Dense 2.4 GHz areas fill 64 AP slots within minutes. PUBLIC so main/ sees the
# same wids_detector_t layout as the core (a mismatch would corrupt memory).
target_compile_definitions(${COMPONENT_LIB} PUBLIC WIDS_MAX_APS=128)
