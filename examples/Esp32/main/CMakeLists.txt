get_filename_component(root ${CMAKE_CURRENT_LIST_DIR}/../../.. ABSOLUTE)
get_filename_component(lib ${root} NAME)
idf_component_register(SRCS main.c ${root}/test/selftest.c
                       INCLUDE_DIRS ${root}/test
                       PRIV_REQUIRES ${lib} esp_timer)
