#
# Copyright (c) 2019-present, Trail of Bits, Inc.
# All rights reserved.
#
# This source code is licensed in accordance with the terms specified in
# the LICENSE file found in the root directory of this source tree.
#

cmake_minimum_required(VERSION 3.21.4)

project("ebpfault")

include("cmake/options.cmake")
include("cmake/settings.cmake")

add_executable(ebpfault
  src/main.cpp

  src/faultinjector.h
  src/faultinjector.cpp

  src/utils.h
  src/utils.cpp

  src/configuration.h
  src/configuration.cpp
)

add_subdirectory("libraries")

target_link_libraries(ebpfault PRIVATE
  ebpfault_cxx_settings

  thirdparty_rapidjson
  thirdparty_cli11

  ebpf
  error
  utils
)

if(EBPFAULT_ENABLE_INSTALL)
  install(TARGETS ebpfault DESTINATION "bin")

  set(license_dir "share/licenses/ebpfault")
  set(ebpf_common "libraries/ebpf-common/src")
  install(FILES LICENSE DESTINATION "${license_dir}")
  install(FILES libraries/CLI11/src/LICENSE DESTINATION "${license_dir}/CLI11")
  install(FILES libraries/rapidjson/src/license.txt DESTINATION "${license_dir}/rapidjson")
  install(FILES "${ebpf_common}/LICENSE" DESTINATION "${license_dir}/ebpf-common")
  install(FILES "${ebpf_common}/libraries/btfparse/src/LICENSE" DESTINATION "${license_dir}/btfparse")
  install(
    FILES
      "${ebpf_common}/libraries/libbpf/src/LICENSE"
      "${ebpf_common}/libraries/libbpf/src/LICENSE.BSD-2-Clause"
      "${ebpf_common}/libraries/libbpf/src/LICENSE.LGPL-2.1"
    DESTINATION "${license_dir}/libbpf"
  )
endif()
