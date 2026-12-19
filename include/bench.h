#pragma once

#include <cstddef>
#include <openssl/evp.h>

namespace rsa_oaep_lab {

struct BenchResult {
    double elapsed_ms = 0.0;
    std::size_t operations = 0;
};

BenchResult bench_keygen(int bits, int reps);
BenchResult bench_encrypt(const EVP_PKEY* pkey, const char* md_name,
                          std::size_t payload_len, std::size_t encrypt_count);
BenchResult bench_decrypt(const EVP_PKEY* pkey, const char* md_name,
                          std::size_t payload_len, std::size_t encrypt_count);
BenchResult bench_encrypt_mt(const EVP_PKEY* pkey, const char* md_name,
                             std::size_t payload_len, std::size_t total_ops,
                             int threads);

std::size_t get_peak_rss_kb();

}  // namespace rsa_oaep_lab
