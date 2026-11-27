# presec vector test: reproduces presec_vectors.json (synced from the presec
# project repo) with this build's presec module and libcrypto.

add_executable(presec_vectors_test presec_vectors_test.c)
add_dependencies(tests presec_vectors_test)
add_test(NAME presec_vectors_test COMMAND presec_vectors_test)
target_include_directories(presec_vectors_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(presec_vectors_test PRIVATE presec)

add_executable(presec_ue_core_test presec_ue_core_test.c)
add_dependencies(tests presec_ue_core_test)
add_test(NAME presec_ue_core_test COMMAND presec_ue_core_test)
target_include_directories(presec_ue_core_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(presec_ue_core_test PRIVATE presec)

# T7b / D10: OCUDU-encoded RRCReject / RRCRelease re-encoded by asn1c -> identical R, protection verifies
add_executable(presec_rrc_reencode_test presec_rrc_reencode_test.c)
target_include_directories(presec_rrc_reencode_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(presec_rrc_reencode_test PRIVATE presec asn1_nr_rrc)
add_dependencies(tests presec_rrc_reencode_test)
add_test(NAME presec_rrc_reencode_test COMMAND presec_rrc_reencode_test)
