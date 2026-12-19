#include "bench.h"
#include "rsa_oaep.h"

#include <chrono>
#include <cstdlib>
#include <vector>
#include <thread>
#include <fstream>
#include <string>

namespace rsa_oaep_lab {

namespace {

using Clock = std::chrono::steady_clock;

double ms_between(Clock::time_point a, Clock::time_point b) {
    return std::chrono::duration<double, std::milli>(b - a).count();
}

std::vector<unsigned char> make_payload(std::size_t len) {
    std::vector<unsigned char> v(len);
    for (std::size_t i = 0; i < len; ++i) {
        v[i] = static_cast<unsigned char>('A' + (i % 26));
    }
    return v;
}

}  // namespace

BenchResult bench_keygen(int bits, int reps) {
    BenchResult r;
    if (reps <= 0) return r;
    auto t0 = Clock::now();
    for (int i = 0; i < reps; ++i) {
        KeyPair kp;
        if (generate_rsa_keypair(kp, bits)) {
            free_keypair(kp);
        }
    }
    auto t1 = Clock::now();
    r.elapsed_ms = ms_between(t0, t1);
    r.operations = static_cast<std::size_t>(reps);
    return r;
}

BenchResult bench_encrypt(const EVP_PKEY* pkey, const char* md_name,
                          std::size_t payload_len, std::size_t encrypt_count) {
    BenchResult r;
    if (pkey == nullptr || encrypt_count == 0) return r;
    auto payload = make_payload(payload_len);

    auto t0 = Clock::now();
    for (std::size_t i = 0; i < encrypt_count; ++i) {
        unsigned char* ct = nullptr;
        std::size_t ct_len = 0;
        if (encrypt_oaep(pkey, payload.data(), payload.size(), md_name,
                         &ct, &ct_len)) {
            free_buffer(ct);
        }
    }
    auto t1 = Clock::now();
    r.elapsed_ms = ms_between(t0, t1);
    r.operations = encrypt_count;
    return r;
}

BenchResult bench_decrypt(const EVP_PKEY* pkey, const char* md_name,
                          std::size_t payload_len, std::size_t encrypt_count) {
    BenchResult r;
    if (pkey == nullptr || encrypt_count == 0) return r;
    auto payload = make_payload(payload_len);

    unsigned char* ct = nullptr;
    std::size_t ct_len = 0;
    if (!encrypt_oaep(pkey, payload.data(), payload.size(), md_name,
                      &ct, &ct_len)) {
        return r;
    }

    auto t0 = Clock::now();
    for (std::size_t i = 0; i < encrypt_count; ++i) {
        unsigned char* pt = nullptr;
        std::size_t pt_len = 0;
        if (decrypt_oaep(pkey, ct, ct_len, md_name, &pt, &pt_len)) {
            free_buffer(pt);
        }
    }
    auto t1 = Clock::now();

    free_buffer(ct);
    r.elapsed_ms = ms_between(t0, t1);
    r.operations = encrypt_count;
    return r;
}

BenchResult bench_encrypt_mt(const EVP_PKEY* pkey, const char* md_name,
                             std::size_t payload_len, std::size_t total_ops,
                             int threads) {
    BenchResult r;
    if (pkey == nullptr || threads <= 0 || total_ops == 0) return r;

    auto payload = make_payload(payload_len);
    const std::size_t per_thread = total_ops / static_cast<std::size_t>(threads);

    std::vector<std::thread> workers;
    workers.reserve(static_cast<std::size_t>(threads));

    auto t0 = Clock::now();
    for (int t = 0; t < threads; ++t) {
        workers.emplace_back([&, payload]() {
            for (std::size_t i = 0; i < per_thread; ++i) {
                unsigned char* ct = nullptr;
                std::size_t ct_len = 0;
                if (encrypt_oaep(pkey, payload.data(), payload.size(),
                                 md_name, &ct, &ct_len)) {
                    free_buffer(ct);
                }
            }
        });
    }
    for (auto& w : workers) w.join();
    auto t1 = Clock::now();

    r.elapsed_ms = ms_between(t0, t1);
    r.operations = per_thread * static_cast<std::size_t>(threads);
    return r;
}

std::size_t get_peak_rss_kb() {
    std::ifstream f("/proc/self/status");
    std::string line;
    while (std::getline(f, line)) {
        if (line.rfind("VmHWM:", 0) == 0) {
            return static_cast<std::size_t>(std::stoul(line.substr(6)));
        }
    }
    return 0;
}

}  // namespace rsa_oaep_lab
