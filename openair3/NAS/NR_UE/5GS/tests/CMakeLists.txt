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

# standard AUTN verification (nr_aka_autn.c), TS 35.208 test set 1
add_executable(nr_aka_autn_test nr_aka_autn_test.c ${OPENAIR3_DIR}/NAS/NR_UE/nr_aka_autn.c
               ${OPENAIR3_DIR}/NAS/UE/API/USIM/aka_functions.c)
add_dependencies(tests nr_aka_autn_test)
add_test(NAME nr_aka_autn_test COMMAND nr_aka_autn_test)
target_include_directories(nr_aka_autn_test PRIVATE ${OPENAIR3_DIR}/NAS/NR_UE ${OPENAIR3_DIR}/NAS/UE/API/USIM)
target_link_libraries(nr_aka_autn_test PRIVATE UTIL ITTI) # aka_functions.c logs through OAI's logger (as presec_nas_ies_test)
