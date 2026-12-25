#include "aws_lc_test.hpp"

#include <openssl/aead.h>

#include <stdexcept>

struct aws_lc_test::Impl
{
    const Key m_key;
    const AdditionalKey m_additionalKey;
    dynamic_iv m_iv;
    EVP_AEAD_CTX m_ctx{};

    Impl(Key key, AdditionalKey additionalKey, dynamic_iv iv)
    : m_key(key),
    m_additionalKey(additionalKey),
    m_iv(iv)
    {
        EVP_AEAD_CTX_zero(&m_ctx);

        const EVP_AEAD* aead = EVP_aead_aes_256_gcm();
        if (EVP_AEAD_key_length(aead) != KEY_SIZE ||
            EVP_AEAD_nonce_length(aead) != IV_SIZE ||
            EVP_AEAD_max_tag_len(aead) != TAG_SIZE)
        {
            throw std::runtime_error("AWS-LC AES-256-GCM parameters mismatch");
        }

        if (EVP_AEAD_CTX_init(&m_ctx, aead, m_key.data(), m_key.size(), TAG_SIZE, nullptr) != 1)
            throw std::runtime_error("AWS-LC AEAD context initialization failed");
    }

    ~Impl()
    {
        EVP_AEAD_CTX_cleanup(&m_ctx);
    }
};

aws_lc_test::aws_lc_test(Key key, AdditionalKey additionalKey, dynamic_iv iv)
: m_impl(std::make_unique<Impl>(key, additionalKey, iv))
{
}

aws_lc_test::~aws_lc_test() = default;
aws_lc_test::aws_lc_test(aws_lc_test&&) noexcept = default;
aws_lc_test& aws_lc_test::operator=(aws_lc_test&&) noexcept = default;

EncryptedData aws_lc_test::encrypt(const std::string& plaintext)
{
    m_impl->m_iv.dynamic_part++; // change iv for every encryption
    EncryptedData result;
    memcpy(result.iv.iv.data(), m_impl->m_iv.iv.data(), m_impl->m_iv.iv.size());
    result.ciphertext.resize(plaintext.size());

    size_t tag_len = 0;
    const int ret = EVP_AEAD_CTX_seal_scatter(
        &m_impl->m_ctx,
        result.ciphertext.data(),
        result.tag.data(),
        &tag_len,
        result.tag.size(),
        result.iv.iv.data(),
        result.iv.iv.size(),
        reinterpret_cast<const uint8_t*>(plaintext.data()),
        plaintext.size(),
        nullptr,
        0,
        m_impl->m_additionalKey.data(),
        m_impl->m_additionalKey.size());

    if (ret != 1 || tag_len != TAG_SIZE) [[unlikely]]
        throw std::runtime_error("AWS-LC encryption failed");

    return result;
}

std::string aws_lc_test::decrypt(const EncryptedData& encrypted)
{
    std::string plaintext(encrypted.ciphertext.size(), '\0');

    const int ret = EVP_AEAD_CTX_open_gather(
        &m_impl->m_ctx,
        reinterpret_cast<uint8_t*>(plaintext.data()),
        encrypted.iv.iv.data(),
        encrypted.iv.iv.size(),
        encrypted.ciphertext.data(),
        encrypted.ciphertext.size(),
        encrypted.tag.data(),
        encrypted.tag.size(),
        m_impl->m_additionalKey.data(),
        m_impl->m_additionalKey.size());

    if (ret != 1) [[unlikely]]
        throw std::runtime_error("Authentication failed: data modified or wrong key");

    return plaintext;
}
