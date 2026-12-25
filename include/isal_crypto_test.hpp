#pragma once
#include "common.hpp"

#include <isa-l_crypto/aes_gcm.h>
#include <isa-l_crypto/isal_crypto_api.h>

#include <print>
#include <stdexcept>
#include <string>

static_assert(KEY_SIZE == ISAL_GCM_256_KEY_LEN, "KEY_SIZE must match ISAL_GCM_256_KEY_LEN");
static_assert(IV_SIZE == ISAL_GCM_IV_LEN, "IV_SIZE must match ISAL_GCM_IV_LEN");
static_assert(TAG_SIZE == ISAL_GCM_MAX_TAG_LEN, "TAG_SIZE must match ISAL_GCM_MAX_TAG_LEN");

class isal_crypto_test
{
public:
    isal_crypto_test(Key key, AdditionalKey additionalKey, dynamic_iv iv)
    : m_key(key),
    m_additionalKey(additionalKey),
    m_iv(iv)
    {
        // std::println("Key {}, \nIV {} ({} {})", m_key, m_iv.iv, m_iv.static_part, m_iv.dynamic_part);

        if (isal_aes_gcm_pre_256(m_key.data(), &m_key_data) != ISAL_CRYPTO_ERR_NONE)
            throw std::runtime_error("ISA-L crypto key pre-processing failed");
    }

    EncryptedData encrypt(const std::string& plaintext)
    {
        m_iv.dynamic_part++; // change iv for every encryption
        EncryptedData result;
        memcpy(result.iv.iv.data(), m_iv.iv.data(), m_iv.iv.size());
        result.ciphertext.resize(plaintext.size());

        const int ret = isal_aes_gcm_enc_256(
            &m_key_data,
            &m_ctx,
            result.ciphertext.data(),
            reinterpret_cast<const uint8_t*>(plaintext.data()),
            plaintext.size(),
            result.iv.iv.data(),
            m_additionalKey.data(),
            m_additionalKey.size(),
            result.tag.data(),
            TAG_SIZE);

        if (ret != ISAL_CRYPTO_ERR_NONE) [[unlikely]]
            throw std::runtime_error("ISA-L crypto encryption failed");

        return result;
    }

    std::string decrypt(const EncryptedData& encrypted)
    {
        std::string plaintext(encrypted.ciphertext.size(), '\0');
        Tag computed_tag{};

        const int ret = isal_aes_gcm_dec_256(
            &m_key_data,
            &m_ctx,
            reinterpret_cast<uint8_t*>(plaintext.data()),
            encrypted.ciphertext.data(),
            encrypted.ciphertext.size(),
            encrypted.iv.iv.data(),
            m_additionalKey.data(),
            m_additionalKey.size(),
            computed_tag.data(),
            TAG_SIZE);

        if (ret != ISAL_CRYPTO_ERR_NONE) [[unlikely]]
            throw std::runtime_error("ISA-L crypto decryption failed");

        uint8_t diff = 0;
        for (size_t i = 0; i < TAG_SIZE; ++i)
            diff |= computed_tag[i] ^ encrypted.tag[i];

        if (diff != 0) [[unlikely]]
            throw std::runtime_error("Authentication failed: data modified or wrong key");

        return plaintext;
    }

private:
    const Key m_key;
    const AdditionalKey m_additionalKey;
    dynamic_iv m_iv;
    struct isal_gcm_key_data m_key_data{};
    struct isal_gcm_context_data m_ctx{};
};
