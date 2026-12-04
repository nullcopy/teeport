cmake_minimum_required(VERSION 3.22)
project(teeport_nvidia_offline LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
foreach(required NVAT_SOURCE NVAT_PREFIX NVAT_JSON NVAT_JWT NVAT_FMT NVAT_SPDLOG
                 NVAT_OPENSSL NVAT_CURL NVAT_XMLSEC NVAT_LIBXML2
                  HELPER_CONFIG HELPER_CONFIG_SHA256 OCSP_ROOT_GENERATOR)
  if(NOT DEFINED ${required})
    message(FATAL_ERROR "Missing explicit pinned build input")
  endif()
endforeach()
find_package(Python3 REQUIRED COMPONENTS Interpreter)
execute_process(COMMAND ${Python3_EXECUTABLE} ${OCSP_ROOT_GENERATOR}
  ${NVAT_SOURCE}/src/internal/certs.h ${CMAKE_CURRENT_BINARY_DIR}/ocsp_production_roots.hpp
  COMMAND_ERROR_IS_FATAL ANY)
function(configure_nvat_target target)
target_sources(${target} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/ocsp_cache.cpp)
target_compile_definitions(${target} PRIVATE
  SPDLOG_FMT_EXTERNAL FMT_HEADER_ONLY XMLSEC_NO_SIZE_T XMLSEC_NO_XSLT=1
  XMLSEC_NO_FTP=1 XMLSEC_NO_MD5=1 XMLSEC_NO_GOST=1 XMLSEC_NO_GOST2012=1
  XMLSEC_NO_CRYPTO_DYNAMIC_LOADING=1 XMLSEC_CRYPTO_OPENSSL=1
  TEEPORT_NVIDIA_CONFIG="${HELPER_CONFIG}"
  TEEPORT_NVIDIA_CONFIG_SHA256="${HELPER_CONFIG_SHA256}")
target_include_directories(${target} PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${CMAKE_CURRENT_BINARY_DIR}
  ${NVAT_SOURCE}/include ${NVAT_SOURCE}/src ${NVAT_PREFIX}/include
  ${NVAT_JSON}/include ${NVAT_JWT}/include ${NVAT_FMT}/include ${NVAT_SPDLOG}/include
  ${NVAT_OPENSSL}/include ${NVAT_CURL}/include ${NVAT_XMLSEC}/include/xmlsec1
  ${NVAT_LIBXML2}/include/libxml2)
target_link_libraries(${target} PRIVATE
  ${NVAT_PREFIX}/lib/libnvat.so ${NVAT_OPENSSL}/lib/libcrypto.a pthread dl)
set_target_properties(${target} PROPERTIES
  BUILD_RPATH "${NVAT_PREFIX}/lib" INSTALL_RPATH "${NVAT_PREFIX}/lib")
endfunction()
add_executable(teeport-nvidia-offline src/helper.cpp)
configure_nvat_target(teeport-nvidia-offline)
install(TARGETS teeport-nvidia-offline RUNTIME DESTINATION bin)
option(BUILD_POLICY_TESTS "Build non-authentication policy unit tests" OFF)
if(BUILD_POLICY_TESTS)
  add_executable(teeport-nvidia-policy-tests ${POLICY_TEST_SOURCE})
  configure_nvat_target(teeport-nvidia-policy-tests)
  target_compile_definitions(teeport-nvidia-policy-tests PRIVATE
    POLICY_FIXTURE_DIRECTORY="${POLICY_FIXTURE_DIRECTORY}")
  if(POLICY_EXPECT_VBIOS)
    target_compile_definitions(teeport-nvidia-policy-tests PRIVATE POLICY_EXPECT_VBIOS)
  endif()
endif()
option(BUILD_OCSP_INTEGRATION_FIXTURES "Build offline negative cache fixture generator" OFF)
if(BUILD_OCSP_INTEGRATION_FIXTURES)
  add_executable(teeport-ocsp-helper-fixtures ${OCSP_FIXTURE_SOURCE})
  configure_nvat_target(teeport-ocsp-helper-fixtures)
  install(TARGETS teeport-ocsp-helper-fixtures RUNTIME DESTINATION bin)
endif()
