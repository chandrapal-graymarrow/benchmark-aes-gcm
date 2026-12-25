#pragma once
#include "common.hpp"

#include <memory>
#include <string>

class aws_lc_test
{
public:
    aws_lc_test(Key key, AdditionalKey additionalKey, dynamic_iv iv);
    ~aws_lc_test();

    aws_lc_test(const aws_lc_test&) = delete;
    aws_lc_test& operator=(const aws_lc_test&) = delete;
    aws_lc_test(aws_lc_test&&) noexcept;
    aws_lc_test& operator=(aws_lc_test&&) noexcept;

    EncryptedData encrypt(const std::string& plaintext);
    std::string decrypt(const EncryptedData& encrypted);

private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};
