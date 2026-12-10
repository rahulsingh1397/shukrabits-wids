cmake_minimum_required(VERSION 3.22)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
# Only pull in what main/ asks for (faster builds, smaller binary).
idf_build_set_property(MINIMAL_BUILD ON)
project(c6_wids)
