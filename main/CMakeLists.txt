idf_component_register(SRCS "main.c" "capture.c" "hopper.c" "status_led.c" "pn532.c" "gps.c" "radios.c"
                            "bus.c" "display.c" "ui.c" "netra_img.c" "sdlog.c" "ble.c" "zb.c" "ir.c"
                            "space_grotesk_12.c" "space_grotesk_14.c" "space_grotesk_20.c" "space_grotesk_28.c"
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES wids_core esp_wifi esp_event esp_timer nvs_flash esp_driver_rmt
                                     esp_driver_i2c esp_driver_uart esp_driver_gpio esp_driver_spi mbedtls
                                     esp_lcd esp_driver_ledc fatfs sdmmc esp_driver_sdspi esp_ringbuf
                                     bt ieee802154 esp_coex)
