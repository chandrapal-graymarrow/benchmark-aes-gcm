#pragma once
#include "common.hpp"

#include <print>
#include <memory>
#include <openssl/evp.h>
#include <openssl/rand.h>


class openssl_test
{
public:
    using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

public:
    openssl_test(Key key, AdditionalKey additionalKey, dynamic_iv iv)
    : m_key(key),
    m_additionalKey(additionalKey),
    m_iv(iv),
    enc_ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free),
    dec_ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free)
    {
        // std::println("Key {}, \nIV {} ({} {})", m_key, m_iv.iv, m_iv.static_part, m_iv.dynamic_part);
        if (!enc_ctx) throw std::runtime_error("Context allocation failed");

        if (EVP_EncryptInit_ex(enc_ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
            throw std::runtime_error("Encryption initialization failed");

        if (EVP_CIPHER_CTX_ctrl(enc_ctx.get(), EVP_CTRL_GCM_SET_IVLEN, IV_SIZE, nullptr) != 1)
            throw std::runtime_error("IV configuration failed");

        EVP_EncryptInit(enc_ctx.get(), NULL, m_key.data(), NULL);

        // Dec ctx
        if (!dec_ctx) throw std::runtime_error("Context allocation failed");

        if (EVP_DecryptInit_ex(dec_ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
            throw std::runtime_error("Decryption initialization failed");
        
        if (EVP_CIPHER_CTX_ctrl(dec_ctx.get(), EVP_CTRL_GCM_SET_IVLEN, IV_SIZE, nullptr) != 1)
            throw std::runtime_error("IV configuration failed");

        EVP_DecryptInit(dec_ctx.get(), nullptr, m_key.data(), nullptr);
    }

    EncryptedData encrypt(const std::string& plaintext)
    {
        m_iv.dynamic_part++; // change iv for every encryption
        EncryptedData result;
        memcpy(result.iv.iv.data(), m_iv.iv.data(), m_iv.iv.size());

        if(EVP_EncryptInit(enc_ctx.get(), nullptr, nullptr, result.iv.iv.data()) != 1) [[unlikely]]
            throw std::runtime_error("IV initialization failed");

        int len   = 0;
        int ciphertext_len = 0;

        if(EVP_EncryptUpdate(enc_ctx.get(), NULL, &len, m_additionalKey.data(), m_additionalKey.size()) != 1) [[unlikely]]
            throw std::runtime_error("encrypt: Additional Key initialization failed");

        result.ciphertext.resize(plaintext.size() + 16);


        if(EVP_EncryptUpdate(enc_ctx.get(), result.ciphertext.data(), &len, reinterpret_cast<const byte*>(plaintext.data()), static_cast<int>(plaintext.size())) != 1) [[unlikely]]
            throw std::runtime_error("Encryption failed");

        ciphertext_len = len;

        if(EVP_EncryptFinal_ex(enc_ctx.get(), result.ciphertext.data() + ciphertext_len, &len) != 1) [[unlikely]]
            throw std::runtime_error("Encryption finalization failed");

        ciphertext_len += len;
        result.ciphertext.resize(ciphertext_len);

        if(EVP_CIPHER_CTX_ctrl(enc_ctx.get(), EVP_CTRL_GCM_GET_TAG, TAG_SIZE, result.tag.data()) != 1) [[unlikely]]
            throw std::runtime_error("Tag retrieval failed");

        return result;
    }

    std::string decrypt(const EncryptedData& encrypted)
    {
        if (EVP_DecryptInit(dec_ctx.get(), nullptr, nullptr, encrypted.iv.iv.data()) != 1)
            throw std::runtime_error("Key initialization failed");

        std::string plaintext(encrypted.ciphertext.size(), '\0');

        int len = 0;
        int plaintext_len = 0;

        if(EVP_DecryptUpdate(dec_ctx.get(), NULL, &len, m_additionalKey.data(), m_additionalKey.size()) != 1)
            throw std::runtime_error("decrypt: Additional Key initialization failed");

        if (EVP_DecryptUpdate(dec_ctx.get(), reinterpret_cast<byte*>(plaintext.data()), &len, encrypted.ciphertext.data(), static_cast<int>(encrypted.ciphertext.size())) != 1)
            throw std::runtime_error("Decryption failed");

        plaintext_len = len;
        Tag tag = encrypted.tag;

        if (EVP_CIPHER_CTX_ctrl(dec_ctx.get(), EVP_CTRL_GCM_SET_TAG, TAG_SIZE, tag.data()) != 1)
            throw std::runtime_error("Tag configuration failed");

        if (EVP_DecryptFinal_ex(dec_ctx.get(), reinterpret_cast<byte*>(plaintext.data()) + plaintext_len, &len) != 1)
            throw std::runtime_error("Authentication failed: data modified or wrong key");

        plaintext_len += len;
        plaintext.resize(plaintext_len);

        return plaintext;
    }

private:
    const Key m_key;
    const AdditionalKey m_additionalKey;
    dynamic_iv m_iv;
    CipherContext enc_ctx;
    CipherContext dec_ctx;

};
