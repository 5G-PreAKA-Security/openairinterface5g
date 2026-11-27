# SPDX-License-Identifier: LicenseRef-CSSL-1.0

message(STATUS "Add test nas_lib_test")

add_executable(nas_lib_test nas_lib_test.c)

add_dependencies(tests nas_lib_test)
add_test(NAME nas_lib_test COMMAND nas_lib_test)

target_link_libraries(nas_lib_test PRIVATE
    nr_nas
)

target_include_directories(nas_lib_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
)

# presec (V13) T4: presec NAS IEs reproduce the shared vector messages
add_executable(presec_nas_ies_test presec_nas_ies_test.c presec_nas_stubs.c)
add_dependencies(tests presec_nas_ies_test)
add_test(NAME presec_nas_ies_test COMMAND presec_nas_ies_test)
target_link_libraries(presec_nas_ies_test PRIVATE nr_nas nas_utils SECURITY ITTI lib_uicc)
target_include_directories(presec_nas_ies_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${OPENAIR3_DIR}/presec/tests)
