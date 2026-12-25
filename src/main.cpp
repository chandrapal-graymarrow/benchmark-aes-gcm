#include "openssl_test.hpp"
#include "isal_crypto_test.hpp"
#include "aws_lc_test.hpp"
#include "boringssl_test.hpp"

#include <algorithm>
#include <print>
#include <fstream>
#include <unordered_map>

Key generate_key()
{
    Key key{};

    if (RAND_bytes(key.data(), key.size()) != 1)
        throw std::runtime_error("Key generation failed");

    return key;
}

AdditionalKey generate_additional_Key()
{
    AdditionalKey key{};

    if (RAND_bytes(key.data(), key.size()) != 1)
        throw std::runtime_error("Key generation failed");

    return key;
}

dynamic_iv generate_iv()
{
    dynamic_iv iv{};

    if (RAND_bytes(iv.iv.data(), iv.iv.size()) != 1)
        throw std::runtime_error("IV generation failed");

    return iv;
}


template<typename encrypter_t, bool print_decrypted_text = false>
void encrypt_data_test(const std::string& name, const std::vector<std::string>& texts, const Key& key, const AdditionalKey& additional_Key, const dynamic_iv& iv,
                        uint64_t& total_time_out)
{
    std::vector<EncryptedData> result_out;
    result_out.reserve(texts.size());

    encrypter_t encrypter {key, additional_Key, iv};
    
    const auto perf_start = perf_counter::start();
    for(const auto text : texts)
    {
        result_out.emplace_back(encrypter.encrypt(text));
    }
    const auto perf_end = perf_counter::end();
    
    if constexpr(print_decrypted_text)
    {
        std::println("{} Took {} {} to encrypt", name, perf_end - perf_start, perf_unit);
    }
    total_time_out = perf_end - perf_start;

    for(uint32_t i = 0; i < result_out.size(); i++)
    {
        const auto plain_text = encrypter.decrypt(result_out[i]);
        if(texts[i] != plain_text)
        {
            throw std::runtime_error(std::format("Decrpted text doesn't match original, {}, {}, {}", i, texts[i], plain_text));
        }
        if constexpr(print_decrypted_text)
        {
            std::println("Decrypted text ({}): {}", i, plain_text);
        }
    }
}

int main(int argc, char* argv[])
{
    if (argc < 3)
    {
        std::println("Usage: {} <filename> <repeat count>", argv[0]);
        return 1;
    }

    const std::string filename = argv[1];
    const uint32_t repeat_count = std::stoi(argv[2]);
    std::ifstream file(filename);

    if (!file.is_open())
    {
        std::println("Failed to open file: {}", filename);
        return 1;
    }

    std::vector<std::string> texts;
    std::string line;

    while (std::getline(file, line))
    {
        texts.push_back(line);
    }

    const auto key = generate_key();
    const auto additional_Key = generate_additional_Key();
    const auto iv = generate_iv();
    
    constexpr uint32_t TEST_CASE_COUNT = 4;
    std::vector<std::array<std::pair<std::string, uint64_t>, TEST_CASE_COUNT>> repeated_test_results;
    repeated_test_results.reserve(repeat_count);
 
    for(int repeat_index = 0;repeat_index < repeat_count; repeat_index++)
    {
        std::array<std::pair<std::string, uint64_t>, TEST_CASE_COUNT> test_results = {
            std::pair{"Openssl", 0}, 
            std::pair{"ISA-L Crypto", 0},
            std::pair{"AWS-LC", 0},
            std::pair{"BoringSSL", 0},
        };
        encrypt_data_test<openssl_test>(test_results[0].first, texts, key, additional_Key, iv, test_results[0].second);
        encrypt_data_test<isal_crypto_test>(test_results[1].first, texts, key, additional_Key, iv, test_results[1].second);
        encrypt_data_test<aws_lc_test>(test_results[2].first, texts, key, additional_Key, iv, test_results[2].second);
        encrypt_data_test<boringssl_test>(test_results[3].first, texts, key, additional_Key, iv, test_results[3].second);

        std::ranges::sort(test_results, {}, &std::pair<std::string, uint64_t>::second);

        std::println("\nRun {}/{} (fastest to slowest):", repeat_index + 1, repeat_count);
        for (size_t i = 0; i < test_results.size(); ++i)
        {
            std::println("{}. {}: {} {}", i + 1, test_results[i].first, test_results[i].second, perf_unit);
        }

        const auto& [fastest_name, fastest_time] = test_results.front();
        const auto& [slowest_name, slowest_time] = test_results.back();
        if (fastest_time > 0)
        {
            const double diff = static_cast<double>(slowest_time - fastest_time);
            const double pct_faster = (diff / static_cast<double>(slowest_time)) * 100.0;
            const double pct_slower = (diff / static_cast<double>(fastest_time)) * 100.0;
            std::println("{} is {:.2f}% faster than {} ({} is {:.2f}% slower)",
                fastest_name, pct_faster, slowest_name, slowest_name, pct_slower);
        }

        repeated_test_results.emplace_back(test_results);
    }

    if (!repeated_test_results.empty())
    {
        struct CombinedStats
        {
            std::string name;
            uint64_t min_time = 0;
            uint64_t max_time = 0;
            double avg_time = 0.0;
            double median_time = 0.0;
        };

        std::unordered_map<std::string, std::vector<uint64_t>> samples_by_name;
        for (const auto& run : repeated_test_results)
        {
            for (const auto& [name, time] : run)
            {
                samples_by_name[name].push_back(time);
            }
        }

        std::vector<CombinedStats> combined;
        combined.reserve(samples_by_name.size());
        for (auto& [name, samples] : samples_by_name)
        {
            std::ranges::sort(samples);
            double sum = 0.0;
            for (uint64_t t : samples)
            {
                sum += static_cast<double>(t);
            }
            const size_t n = samples.size();
            const double median = (n % 2 == 1)
                ? static_cast<double>(samples[n / 2])
                : (static_cast<double>(samples[n / 2 - 1]) + static_cast<double>(samples[n / 2])) / 2.0;

            combined.push_back(CombinedStats{
                .name = name,
                .min_time = samples.front(),
                .max_time = samples.back(),
                .avg_time = sum / static_cast<double>(n),
                .median_time = median,
            });
        }

        std::ranges::sort(combined, {}, &CombinedStats::median_time);

        std::println("\n=== Combined Results over {} runs (sorted by median, {}) ===", repeated_test_results.size(), perf_unit);
        std::println("{:<4} {:<15} {:>12} {:>12} {:>12} {:>12} {:>10}",
            "#", "Library", "Median", "Avg", "Min", "Max", "vs Best");
        std::println("{:-<83}", "");

        const double best_median = combined.front().median_time;
        for (size_t i = 0; i < combined.size(); ++i)
        {
            const auto& s = combined[i];
            const double ratio = (best_median > 0.0) ? (s.median_time / best_median) : 0.0;
            std::println("{:<4} {:<15} {:>12.1f} {:>12.1f} {:>12} {:>12} {:>9.2f}x",
                i + 1, s.name, s.median_time, s.avg_time, s.min_time, s.max_time, ratio);
        }

        const auto& fastest = combined.front();
        const auto& slowest = combined.back();
        if (fastest.median_time > 0.0 && slowest.median_time > 0.0)
        {
            const double diff = slowest.median_time - fastest.median_time;
            const double pct_faster = (diff / slowest.median_time) * 100.0;
            const double pct_slower = (diff / fastest.median_time) * 100.0;
            std::println("\nBy median: {} is {:.2f}% faster than {} ({} is {:.2f}% slower)",
                fastest.name, pct_faster, slowest.name, slowest.name, pct_slower);
        }
    }
    
    return 0;
}