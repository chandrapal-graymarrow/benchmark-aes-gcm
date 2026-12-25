#pragma once
#include <array>
#include <vector>
#include <cstdint>
#include <cstring>
#include <cstdint>
#include <x86intrin.h>

constexpr int32_t KEY_SIZE      = 32;
constexpr int32_t IV_SIZE       = 16;
constexpr int32_t TAG_SIZE      = 16;
constexpr int32_t STATIC_IV_LEN = 8;
constexpr int32_t AAD_LEN       = 12;


using byte = unsigned char;
using Key = std::array<byte, KEY_SIZE>;
using AdditionalKey = std::array<byte, AAD_LEN>;
using IV = std::array<byte, IV_SIZE>;
using Tag = std::array<byte, TAG_SIZE>;

union dynamic_iv
{
    IV iv;
    struct
    {
        std::array<byte, STATIC_IV_LEN> static_part;
        int64_t dynamic_part;
    };
};


struct EncryptedData
{
    dynamic_iv iv;
    Tag tag;
    std::vector<byte> ciphertext;
};


#define perf_unit "tsc ticks"
class perf_counter
{
public:
    static inline uint64_t start()
    {
        _mm_lfence();
        return __rdtsc();
    }

    static inline uint64_t end()
    {
        unsigned int aux;

        const auto tsc = __rdtscp(&aux);
        _mm_lfence();

        return tsc;
    }
};