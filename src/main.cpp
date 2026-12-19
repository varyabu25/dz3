#include "rsa_oaep.h"
#include "bench.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

void print_bench(const char* title, const rsa_oaep_lab::BenchResult& r) {
    std::printf("%-38s: %10.3f ms  (%zu ops)\n",
                title, r.elapsed_ms, r.operations);
}

void bench_whole_vs_chunked(const EVP_PKEY* pkey, const char* md_name,
                            std::size_t reps) {
    using namespace rsa_oaep_lab;
    const std::size_t whole = max_plaintext_len(2048, md_name);
    const std::size_t half = whole / 2;

    std::vector<unsigned char> payload(whole, 'A');

    auto t0 = std::chrono::steady_clock::now();
    for (std::size_t i = 0; i < reps; ++i) {
        unsigned char* ct = nullptr;
        std::size_t ct_len = 0;
        encrypt_oaep(pkey, payload.data(), payload.size(), md_name, &ct, &ct_len);
        free_buffer(ct);
    }
    auto t1 = std::chrono::steady_clock::now();

    auto t2 = std::chrono::steady_clock::now();
    for (std::size_t i = 0; i < reps; ++i) {
        unsigned char* ct1 = nullptr;
        std::size_t ct1_len = 0;
        unsigned char* ct2 = nullptr;
        std::size_t ct2_len = 0;
        encrypt_oaep(pkey, payload.data(), half, md_name, &ct1, &ct1_len);
        encrypt_oaep(pkey, payload.data() + half, half, md_name, &ct2, &ct2_len);
        free_buffer(ct1);
        free_buffer(ct2);
    }
    auto t3 = std::chrono::steady_clock::now();

    double whole_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    double chunk_ms = std::chrono::duration<double, std::milli>(t3 - t2).count();

    std::printf("\n--- whole vs chunked (%zu reps, payload=%zu) ---\n",
                reps, whole);
    std::printf("whole  (1 x %zu): %10.3f ms\n", whole, whole_ms);
    std::printf("chunk  (2 x %zu): %10.3f ms\n", half, chunk_ms);
    std::printf("ratio chunk/whole: %.2f\n", chunk_ms / whole_ms);
}

}  // namespace

int main() {
    using namespace rsa_oaep_lab;

    std::printf("=== RSA-OAEP lab ===\n");

    KeyPair kp;
    if (!generate_rsa_keypair(kp, 2048)) {
        std::printf("keygen failed\n");
        return 1;
    }
    std::printf("keygen ok\n");

    BenchResult kg = bench_keygen(2048, 5);
    std::printf("\n--- bench keygen (2048, 5 reps) ---\n");
    std::printf("total: %.3f ms, avg/key: %.3f ms\n",
                kg.elapsed_ms, kg.elapsed_ms / kg.operations);

    const char* msg = "Hello, RSA-OAEP!";
    unsigned char* ct = nullptr;
    std::size_t ct_len = 0;
    if (!encrypt_oaep(kp.pkey, reinterpret_cast<const unsigned char*>(msg),
                      std::strlen(msg), "SHA-256", &ct, &ct_len)) {
        std::printf("encrypt failed\n");
        free_keypair(kp);
        return 1;
    }
    unsigned char* pt = nullptr;
    std::size_t pt_len = 0;
    if (!decrypt_oaep(kp.pkey, ct, ct_len, "SHA-256", &pt, &pt_len)) {
        std::printf("decrypt failed\n");
        free_buffer(ct);
        free_keypair(kp);
        return 1;
    }
    std::printf("\nroundtrip: %s\n",
                (pt_len == std::strlen(msg) &&
                 std::memcmp(pt, msg, pt_len) == 0) ? "OK" : "FAIL");
    free_buffer(ct);
    free_buffer_secure(pt, pt_len);

    const std::size_t max_len = max_plaintext_len(2048, "SHA-256");
    struct Scale { const char* name; std::size_t ops; };
    const Scale scales[] = {
        {"kilo (~6 ops)", 6},
        {"mega (~5264 ops)", 5264},
        {"hundred-mega (~50000 ops, scaled)", 50000},
    };

    std::printf("\n--- bench encrypt (SHA-256, payload=%zu) ---\n", max_len);
    for (const auto& s : scales) {
        BenchResult r = bench_encrypt(kp.pkey, "SHA-256", max_len, s.ops);
        print_bench(s.name, r);
    }

    std::printf("\n--- bench decrypt (SHA-256, payload=%zu) ---\n", max_len);
    for (const auto& s : scales) {
        BenchResult r = bench_decrypt(kp.pkey, "SHA-256", max_len, s.ops);
        print_bench(s.name, r);
    }

    bench_whole_vs_chunked(kp.pkey, "SHA-256", 1000);

    BenchResult st = bench_encrypt(kp.pkey, "SHA-256", max_len, 5000);
    BenchResult mt = bench_encrypt_mt(kp.pkey, "SHA-256", max_len, 5000, 4);
    std::printf("\n--- single vs multi-thread (5000 ops) ---\n");
    std::printf("st (1 thread): %10.3f ms\n", st.elapsed_ms);
    std::printf("mt (4 threads): %10.3f ms\n", mt.elapsed_ms);
    std::printf("speedup: %.2fx\n", st.elapsed_ms / mt.elapsed_ms);

    BenchResult s256 = bench_encrypt(kp.pkey, "SHA-256", max_len, 2000);
    BenchResult s1 = bench_encrypt(kp.pkey, "SHA-1", max_len, 2000);
    std::printf("\n--- SHA-256 vs SHA-1 (encrypt 2000 ops) ---\n");
    std::printf("SHA-256: %.3f ms, max=%zu\n", s256.elapsed_ms,
                max_plaintext_len(2048, "SHA-256"));
    std::printf("SHA-1:   %.3f ms, max=%zu\n", s1.elapsed_ms,
                max_plaintext_len(2048, "SHA-1"));

    std::printf("\npeak RSS (VmHWM): %zu KB\n", get_peak_rss_kb());

    // Экстраполяция на 100 МБ и 500 МБ
    const double enc_ms_per_op = s256.elapsed_ms / 2000.0;
    BenchResult dec_sample = bench_decrypt(kp.pkey, "SHA-256", max_len, 2000);
    const double dec_ms_per_op = dec_sample.elapsed_ms / 2000.0;
    const double ops_100mb = 100.0 * 1024 * 1024 / static_cast<double>(max_len);
    const double ops_500mb = 500.0 * 1024 * 1024 / static_cast<double>(max_len);
    std::printf("\n--- extrapolation to large volumes ---\n");
    std::printf("enc ms/op: %.4f, dec ms/op: %.4f\n", enc_ms_per_op, dec_ms_per_op);
    std::printf("100 MB: %.0f ops -> encrypt %.1f s, decrypt %.1f s\n",
                ops_100mb, ops_100mb * enc_ms_per_op / 1000.0,
                ops_100mb * dec_ms_per_op / 1000.0);
    std::printf("500 MB: %.0f ops -> encrypt %.1f s, decrypt %.1f s\n",
                ops_500mb, ops_500mb * enc_ms_per_op / 1000.0,
                ops_500mb * dec_ms_per_op / 1000.0);

    free_keypair(kp);

    // Замер 3072 бит (по желанию — если быстро)
    std::printf("\n--- bench 3072 ---\n");
    BenchResult kg3 = bench_keygen(3072, 3);
    std::printf("keygen 3072 (3 reps): %.3f ms, avg: %.3f ms\n",
                kg3.elapsed_ms, kg3.elapsed_ms / kg3.operations);

    KeyPair kp3;
    if (generate_rsa_keypair(kp3, 3072)) {
        BenchResult enc3 = bench_encrypt(kp3.pkey, "SHA-256",
                                         max_plaintext_len(3072, "SHA-256"), 100);
        std::printf("encrypt 3072 (100 ops): %.3f ms, avg: %.3f ms\n",
                    enc3.elapsed_ms, enc3.elapsed_ms / enc3.operations);
        free_keypair(kp3);
    }

    return 0;
}
