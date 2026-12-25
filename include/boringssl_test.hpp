#pragma once
#include "common.hpp"

#include <memory>
#include <string>

class boringssl_test
{
public:
    boringssl_test(Key key, AdditionalKey additionalKey, dynamic_iv iv);
    ~boringssl_test();

    boringssl_test(const boringssl_test&) = delete;
    boringssl_test& operator=(const boringssl_test&) = delete;
    boringssl_test(boringssl_test&&) noexcept;
    boringssl_test& operator=(boringssl_test&&) noexcept;

    EncryptedData encrypt(const std::string& plaintext);
    std::string decrypt(const EncryptedData& encrypted);

private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};
