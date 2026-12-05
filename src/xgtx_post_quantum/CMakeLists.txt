monero_add_library(xgtx_post_quantum
  consensus.cpp
  hybrid.cpp
  openssl_provider.cpp
  transparent.cpp)
target_include_directories(xgtx_post_quantum PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(xgtx_post_quantum PUBLIC OpenSSL::Crypto)
