# presec: Pre-Security Initial Access (V13) crypto module, shared by the UE RRC
# (openair2) and NAS (openair3). The .c/.h files are synced from the presec
# project repo (presec/tools/presec_sync_src.sh); do not edit them here.
# presec_ue_core.{h,c} is OAI-specific (UE-side RRC logic, not synced).

add_library(presec STATIC presec_crypto.c presec_proto.c presec_ue_core.c)
target_include_directories(presec PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
# OpenSSL_* comes from pkg_check_modules(OpenSSL openssl) in the top-level CMakeLists.txt
target_include_directories(presec PRIVATE ${OpenSSL_INCLUDE_DIRS})
# Link the libcrypto from pkg-config's libdir (system OpenSSL 3, same as the
# SECURITY lib's plain -lcrypto). A bare find_library would pick
# /usr/local/lib/libcrypto.so (OpenSSL 1.1.1) first on this host.
find_library(PRESEC_LIBCRYPTO crypto PATHS ${OpenSSL_LIBDIR} NO_DEFAULT_PATH REQUIRED)
target_link_libraries(presec PUBLIC ${PRESEC_LIBCRYPTO})
set_target_properties(presec PROPERTIES POSITION_INDEPENDENT_CODE ON)

if(ENABLE_TESTS)
  add_subdirectory(tests)
endif()
