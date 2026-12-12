#include "openssl_provider.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>

#include <memory>

namespace xgtx_post_quantum {

key_pair::key_pair(scheme selected, std::vector<std::uint8_t> public_bytes,
                   std::vector<std::uint8_t> private_bytes)
    : algorithm(selected), public_key(std::move(public_bytes)),
      private_key(std::move(private_bytes)) {}

key_pair& key_pair::operator=(const key_pair& other) {
  if (this == &other) return *this;
  if (!private_key.empty()) OPENSSL_cleanse(private_key.data(), private_key.size());
  algorithm = other.algorithm;
  public_key = other.public_key;
  private_key = other.private_key;
  return *this;
}

key_pair& key_pair::operator=(key_pair&& other) noexcept {
  if (this == &other) return *this;
  if (!private_key.empty()) OPENSSL_cleanse(private_key.data(), private_key.size());
  algorithm = other.algorithm;
  public_key = std::move(other.public_key);
  private_key = std::move(other.private_key);
  return *this;
}

key_pair::~key_pair() {
  if (!private_key.empty()) OPENSSL_cleanse(private_key.data(), private_key.size());
}

namespace {

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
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
struct signature_deleter { void operator()(EVP_SIGNATURE* value) const { EVP_SIGNATURE_free(value); } };

using pkey_ctx_ptr = std::unique_ptr<EVP_PKEY_CTX, pkey_ctx_deleter>;
using pkey_ptr = std::unique_ptr<EVP_PKEY, pkey_deleter>;
using md_ctx_ptr = std::unique_ptr<EVP_MD_CTX, md_ctx_deleter>;
using signature_ptr = std::unique_ptr<EVP_SIGNATURE, signature_deleter>;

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

pkey_ptr import_key_pair(const key_pair& key) {
  const char* name = algorithm_name(key.algorithm);
  if (name == nullptr) return {};
  pkey_ctx_ptr context{EVP_PKEY_CTX_new_from_name(nullptr, name, nullptr)};
  if (!context || EVP_PKEY_fromdata_init(context.get()) <= 0) return {};
  auto* public_bytes = const_cast<std::uint8_t*>(key.public_key.data());
  auto* private_bytes = const_cast<std::uint8_t*>(key.private_key.data());
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, public_bytes,
                                        key.public_key.size()),
      OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, private_bytes,
                                        key.private_key.size()),
      OSSL_PARAM_construct_end()};
  EVP_PKEY* raw = nullptr;
  if (EVP_PKEY_fromdata(context.get(), &raw, EVP_PKEY_KEYPAIR, params) <= 0) return {};
  return pkey_ptr{raw};
}
#endif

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
  return verify_with_context(algorithm, public_key, message, signature, {});
}

bool openssl_verifier::verify_with_context(
    scheme algorithm, const std::vector<std::uint8_t>& public_key,
    const std::vector<std::uint8_t>& message,
    const std::vector<std::uint8_t>& signature,
    const std::vector<std::uint8_t>& context_string) const {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
  try {
    const auto expected = parameters(algorithm);
    if (public_key.size() != expected.public_key_bytes ||
        signature.size() != expected.signature_bytes)
      return false;
  } catch (const std::invalid_argument&) {
    return false;
  }
  if (context_string.size() > 255) return false;
  auto key = import_public_key(algorithm, public_key);
  const char* name = algorithm_name(algorithm);
  pkey_ctx_ptr context{key ? EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr) : nullptr};
  signature_ptr implementation{name ? EVP_SIGNATURE_fetch(nullptr, name, nullptr) : nullptr};
  auto* context_bytes = const_cast<std::uint8_t*>(context_string.data());
  OSSL_PARAM params[2];
  if (context_string.empty()) {
    params[0] = OSSL_PARAM_construct_end();
  } else {
    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context_bytes, context_string.size());
    params[1] = OSSL_PARAM_construct_end();
  }
  if (!key || !context || !implementation ||
      EVP_PKEY_verify_message_init(context.get(), implementation.get(), params) <= 0)
    return false;
  return EVP_PKEY_verify(context.get(), signature.data(), signature.size(),
                         message.data(), message.size()) == 1;
#else
  (void)algorithm; (void)public_key; (void)message; (void)signature; (void)context_string;
  return false;
#endif
}

bool openssl_signer::supports(scheme algorithm) const noexcept {
  return openssl_verifier{}.supports(algorithm);
}

key_pair openssl_signer::generate(scheme algorithm) const {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
  const char* name = algorithm_name(algorithm);
  if (name == nullptr) throw std::invalid_argument("unknown PQ signature scheme");
  pkey_ctx_ptr generation{EVP_PKEY_CTX_new_from_name(nullptr, name, nullptr)};
  if (!generation || EVP_PKEY_keygen_init(generation.get()) <= 0)
    throw std::runtime_error("PQ key generation unavailable");
  EVP_PKEY* raw = nullptr;
  if (EVP_PKEY_generate(generation.get(), &raw) <= 0)
    throw std::runtime_error("PQ key generation failed");
  pkey_ptr generated{raw};
  const auto expected = parameters(algorithm);
  key_pair result{algorithm,
                  std::vector<std::uint8_t>(expected.public_key_bytes),
                  std::vector<std::uint8_t>(expected.private_key_bytes)};
  std::size_t public_size = result.public_key.size();
  std::size_t private_size = result.private_key.size();
  if (EVP_PKEY_get_octet_string_param(generated.get(), OSSL_PKEY_PARAM_PUB_KEY,
                                      result.public_key.data(), result.public_key.size(),
                                      &public_size) <= 0 ||
      EVP_PKEY_get_octet_string_param(generated.get(), OSSL_PKEY_PARAM_PRIV_KEY,
                                      result.private_key.data(), result.private_key.size(),
                                      &private_size) <= 0 ||
      public_size != result.public_key.size() || private_size != result.private_key.size())
    throw std::runtime_error("PQ key export failed");
  return result;
#else
  (void)algorithm;
  throw std::runtime_error("OpenSSL 3.5 post-quantum provider required");
#endif
}

std::vector<std::uint8_t> openssl_signer::sign(
    const key_pair& key, const std::vector<std::uint8_t>& message) const {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
  const auto expected = parameters(key.algorithm);
  if (key.public_key.size() != expected.public_key_bytes ||
      key.private_key.size() != expected.private_key_bytes)
    throw std::invalid_argument("non-canonical PQ key pair");
  auto imported = import_key_pair(key);
  md_ctx_ptr context{EVP_MD_CTX_new()};
  if (!imported || !context ||
      EVP_DigestSignInit_ex(context.get(), nullptr, nullptr, nullptr, nullptr,
                            imported.get(), nullptr) <= 0)
    throw std::runtime_error("PQ signing initialization failed");
  std::vector<std::uint8_t> signature(expected.signature_bytes);
  std::size_t signature_size = signature.size();
  if (EVP_DigestSign(context.get(), signature.data(), &signature_size,
                     message.data(), message.size()) <= 0 ||
      signature_size != signature.size())
    throw std::runtime_error("PQ signing failed");
  return signature;
#else
  (void)key; (void)message;
  throw std::runtime_error("OpenSSL 3.5 post-quantum provider required");
#endif
}

bool provider_self_test() noexcept {
  try {
    openssl_signer signer;
    openssl_verifier verifier;
    auto key = signer.generate(scheme::ml_dsa_65);
    std::vector<std::uint8_t> message{'X', 'G', 'T', 'X', '-', 'P', 'Q', '-', 'K', 'A', 'T'};
    auto signature = signer.sign(key, message);
    if (!verifier.verify(key.algorithm, key.public_key, message, signature)) return false;
    message[0] ^= 1;
    return !verifier.verify(key.algorithm, key.public_key, message, signature);
  } catch (...) {
    return false;
  }
}

} // namespace xgtx_post_quantum
