# presec vector test: reproduces presec_vectors.json (synced from the presec
# project repo) with this build's presec module and libcrypto.

set_directory_properties(PROPERTIES LABELS "presec")

add_executable(presec_vectors_test presec_vectors_test.c)
target_include_directories(presec_vectors_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(presec_vectors_test ocudu_presec)
add_test(NAME presec_vectors_test COMMAND presec_vectors_test)
