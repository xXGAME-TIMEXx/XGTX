#include "openssl_provider.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>

#include <memory>

namespace xgtx_post_quantum {
namespace {

const char* algorithm_name(scheme algorithm) noexcept {
  switch (algorithm) {
    case scheme::ml_dsa_65: return "ML-DSA-65";
    case scheme::slh_dsa_sha2_128s: return "SLH-DSA-SHA2-128s";
  }
  return nullptr;
}

struct pkey_ctx_deleter { void operator()(EVP_PKEY_CTX* value) const { EVP_PKEY_CTX_free(value); } };
struct pkey_deleter { void operator()(EVP_PKEY* value) const { EVP_PKEY_free(value); } };
struct md_ctx_deleter { void operator()(EVP_MD_CTX* value) const { EVP_MD_CTX_free(value); } };

using pkey_ctx_ptr = std::unique_ptr<EVP_PKEY_CTX, pkey_ctx_deleter>;
using pkey_ptr = std::unique_ptr<EVP_PKEY, pkey_deleter>;
using md_ctx_ptr = std::unique_ptr<EVP_MD_CTX, md_ctx_deleter>;

pkey_ptr import_public_key(scheme algorithm, const std::vector<std::uint8_t>& bytes) {
  const char* name = algorithm_name(algorithm);
  if (name == nullptr) return {};
  pkey_ctx_ptr context{EVP_PKEY_CTX_new_from_name(nullptr, name, nullptr)};
  if (!context || EVP_PKEY_fromdata_init(context.get()) <= 0) return {};
  auto* mutable_bytes = const_cast<std::uint8_t*>(bytes.data());
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, mutable_bytes, bytes.size()),
      OSSL_PARAM_construct_end()};
  EVP_PKEY* raw = nullptr;
  if (EVP_PKEY_fromdata(context.get(), &raw, EVP_PKEY_PUBLIC_KEY, params) <= 0) return {};
  return pkey_ptr{raw};
}

} // namespace

bool openssl_verifier::supports(scheme algorithm) const noexcept {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
  const char* name = algorithm_name(algorithm);
  if (name == nullptr) return false;
  pkey_ctx_ptr context{EVP_PKEY_CTX_new_from_name(nullptr, name, nullptr)};
  return static_cast<bool>(context);
#else
  (void)algorithm;
  return false;
#endif
}

bool openssl_verifier::verify(scheme algorithm,
                              const std::vector<std::uint8_t>& public_key,
                              const std::vector<std::uint8_t>& message,
                              const std::vector<std::uint8_t>& signature) const {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
  try {
    const auto expected = parameters(algorithm);
    if (public_key.size() != expected.public_key_bytes ||
        signature.size() != expected.signature_bytes)
      return false;
  } catch (const std::invalid_argument&) {
    return false;
  }
  auto key = import_public_key(algorithm, public_key);
  md_ctx_ptr context{EVP_MD_CTX_new()};
  if (!key || !context) return false;
  if (EVP_DigestVerifyInit_ex(context.get(), nullptr, nullptr, nullptr, nullptr,
                              key.get(), nullptr) <= 0)
    return false;
  return EVP_DigestVerify(context.get(), signature.data(), signature.size(),
                          message.data(), message.size()) == 1;
#else
  (void)algorithm; (void)public_key; (void)message; (void)signature;
  return false;
#endif
}

} // namespace xgtx_post_quantum
