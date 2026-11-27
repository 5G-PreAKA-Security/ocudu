# presec: Pre-Security Initial Access (V13) crypto module.
# The .c/.h files are synced from the presec project repo
# (presec/tools/presec_sync_src.sh); do not edit them here.
# presec_gnb.{h,cpp} is the OCUDU-specific glue (config, cell fields).

find_package(OpenSSL REQUIRED)

add_library(ocudu_presec STATIC presec_crypto.c presec_proto.c presec_gnb.cpp)
target_include_directories(ocudu_presec PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(ocudu_presec PUBLIC OpenSSL::Crypto ocudu_ran)
set_target_properties(ocudu_presec PROPERTIES POSITION_INDEPENDENT_CODE ON)
