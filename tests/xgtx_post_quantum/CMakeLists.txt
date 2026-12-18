add_executable(xgtx_post_quantum_tests
  test_hybrid.cpp
  ../../src/xgtx_post_quantum/consensus.cpp
  ../../src/xgtx_post_quantum/hybrid.cpp
  ../../src/xgtx_post_quantum/openssl_provider.cpp
  ../../src/xgtx_post_quantum/transparent.cpp)
target_compile_features(xgtx_post_quantum_tests PRIVATE cxx_std_17)
target_compile_options(xgtx_post_quantum_tests PRIVATE -Wall -Wextra -Werror)
target_include_directories(xgtx_post_quantum_tests PRIVATE ../../src/xgtx_post_quantum)
target_link_libraries(xgtx_post_quantum_tests PRIVATE OpenSSL::Crypto)
add_test(NAME xgtx_post_quantum COMMAND xgtx_post_quantum_tests)

add_executable(xgtx_pq_parser_stress
  parser_stress.cpp
  ../../src/xgtx_post_quantum/consensus.cpp
  ../../src/xgtx_post_quantum/hybrid.cpp
  ../../src/xgtx_post_quantum/transparent.cpp)
target_compile_features(xgtx_pq_parser_stress PRIVATE cxx_std_17)
target_compile_options(xgtx_pq_parser_stress PRIVATE -Wall -Wextra -Werror)
target_include_directories(xgtx_pq_parser_stress PRIVATE ../../src/xgtx_post_quantum)
target_link_libraries(xgtx_pq_parser_stress PRIVATE OpenSSL::Crypto)
add_test(NAME xgtx_pq_parser_stress COMMAND xgtx_pq_parser_stress)

add_executable(xgtx_pq_testnet_activation
  testnet_activation.cpp
  ../../src/hardforks/hardforks.cpp)
target_compile_features(xgtx_pq_testnet_activation PRIVATE cxx_std_17)
target_compile_options(xgtx_pq_testnet_activation PRIVATE -Wall -Wextra -Werror)
target_include_directories(xgtx_pq_testnet_activation PRIVATE ../../src)
add_test(NAME xgtx_pq_testnet_activation COMMAND xgtx_pq_testnet_activation)

add_executable(xgtx_pq_nist_acvp_verify
  nist_acvp_verify.cpp
  ../../src/xgtx_post_quantum/hybrid.cpp
  ../../src/xgtx_post_quantum/openssl_provider.cpp)
target_compile_features(xgtx_pq_nist_acvp_verify PRIVATE cxx_std_17)
target_compile_options(xgtx_pq_nist_acvp_verify PRIVATE -Wall -Wextra -Werror)
target_include_directories(xgtx_pq_nist_acvp_verify PRIVATE ../../src/xgtx_post_quantum)
target_link_libraries(xgtx_pq_nist_acvp_verify PRIVATE OpenSSL::Crypto)

add_executable(xgtx_pq_benchmark
  benchmark.cpp
  ../../src/xgtx_post_quantum/consensus.cpp
  ../../src/xgtx_post_quantum/hybrid.cpp
  ../../src/xgtx_post_quantum/openssl_provider.cpp)
target_compile_features(xgtx_pq_benchmark PRIVATE cxx_std_17)
target_compile_options(xgtx_pq_benchmark PRIVATE -Wall -Wextra -Werror)
target_include_directories(xgtx_pq_benchmark PRIVATE ../../src/xgtx_post_quantum)
target_link_libraries(xgtx_pq_benchmark PRIVATE OpenSSL::Crypto)

add_executable(xgtx_pq_wallet_lifecycle wallet_lifecycle.cpp)
target_compile_features(xgtx_pq_wallet_lifecycle PRIVATE cxx_std_17)
target_compile_options(xgtx_pq_wallet_lifecycle PRIVATE -Wall -Wextra -Werror)
target_link_libraries(xgtx_pq_wallet_lifecycle PRIVATE wallet cryptonote_core common cncrypto epee ${Boost_PROGRAM_OPTIONS_LIBRARY} ${CMAKE_THREAD_LIBS_INIT} ${EXTRA_LIBRARIES})
