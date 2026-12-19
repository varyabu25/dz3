#include "rsa_oaep.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int g_failed = 0;
int g_passed = 0;

#define CHECK(cond)                                                       \
    do {                                                                  \
        if (cond) {                                                       \
            ++g_passed;                                                   \
        } else {                                                          \
            ++g_failed;                                                   \
            std::printf("FAIL: %s (line %d)\n", #cond, __LINE__);         \
        }                                                                 \
    } while (0)

#define CHECK_EQ(a, b) CHECK((a) == (b))

void test_roundtrip_100() {
    rsa_oaep_lab::KeyPair kp;
    CHECK(rsa_oaep_lab::generate_rsa_keypair(kp, 2048));

    const std::string msg = "Hello, RSA-OAEP!";
    for (int i = 0; i < 100; ++i) {
        unsigned char* ct = nullptr;
        std::size_t ct_len = 0;
        CHECK(rsa_oaep_lab::encrypt_oaep(
            kp.pkey, reinterpret_cast<const unsigned char*>(msg.data()),
            msg.size(), "SHA-256", &ct, &ct_len));

        unsigned char* pt = nullptr;
        std::size_t pt_len = 0;
        CHECK(rsa_oaep_lab::decrypt_oaep(kp.pkey, ct, ct_len, "SHA-256",
                                         &pt, &pt_len));
        CHECK_EQ(pt_len, msg.size());
        CHECK(std::memcmp(pt, msg.data(), msg.size()) == 0);

        rsa_oaep_lab::free_buffer(ct);
        rsa_oaep_lab::free_buffer_secure(pt, pt_len);
    }
    rsa_oaep_lab::free_keypair(kp);
}

void test_same_plaintext_diff_ciphertext() {
    rsa_oaep_lab::KeyPair kp;
    CHECK(rsa_oaep_lab::generate_rsa_keypair(kp, 2048));

    const std::string msg = "same message";
    unsigned char* ct1 = nullptr;
    std::size_t ct1_len = 0;
    unsigned char* ct2 = nullptr;
    std::size_t ct2_len = 0;

    CHECK(rsa_oaep_lab::encrypt_oaep(
        kp.pkey, reinterpret_cast<const unsigned char*>(msg.data()),
        msg.size(), "SHA-256", &ct1, &ct1_len));
    CHECK(rsa_oaep_lab::encrypt_oaep(
        kp.pkey, reinterpret_cast<const unsigned char*>(msg.data()),
        msg.size(), "SHA-256", &ct2, &ct2_len));

    CHECK_EQ(ct1_len, ct2_len);
    CHECK(std::memcmp(ct1, ct2, ct1_len) != 0);

    rsa_oaep_lab::free_buffer(ct1);
    rsa_oaep_lab::free_buffer(ct2);
    rsa_oaep_lab::free_keypair(kp);
}

void test_too_long_plaintext() {
    rsa_oaep_lab::KeyPair kp;
    CHECK(rsa_oaep_lab::generate_rsa_keypair(kp, 2048));

    const std::size_t max_len = rsa_oaep_lab::max_plaintext_len(2048, "SHA-256");
    CHECK_EQ(max_len, 190u);

    std::vector<unsigned char> big(max_len + 1, 'x');
    unsigned char* ct = nullptr;
    std::size_t ct_len = 0;
    CHECK(!rsa_oaep_lab::encrypt_oaep(kp.pkey, big.data(), big.size(),
                                      "SHA-256", &ct, &ct_len));
    CHECK(ct == nullptr);
    CHECK_EQ(ct_len, 0u);

    rsa_oaep_lab::free_keypair(kp);
}

void test_wrong_private_key() {
    rsa_oaep_lab::KeyPair a, b;
    CHECK(rsa_oaep_lab::generate_rsa_keypair(a, 2048));
    CHECK(rsa_oaep_lab::generate_rsa_keypair(b, 2048));

    const std::string msg = "for A only";
    unsigned char* ct = nullptr;
    std::size_t ct_len = 0;
    CHECK(rsa_oaep_lab::encrypt_oaep(
        a.pkey, reinterpret_cast<const unsigned char*>(msg.data()),
        msg.size(), "SHA-256", &ct, &ct_len));

    unsigned char* pt = nullptr;
    std::size_t pt_len = 0;
    CHECK(!rsa_oaep_lab::decrypt_oaep(b.pkey, ct, ct_len, "SHA-256",
                                      &pt, &pt_len));

    rsa_oaep_lab::free_buffer(ct);
    rsa_oaep_lab::free_keypair(a);
    rsa_oaep_lab::free_keypair(b);
}

void test_corrupted_ciphertext() {
    rsa_oaep_lab::KeyPair kp;
    CHECK(rsa_oaep_lab::generate_rsa_keypair(kp, 2048));

    const std::string msg = "tamper me";
    unsigned char* ct = nullptr;
    std::size_t ct_len = 0;
    CHECK(rsa_oaep_lab::encrypt_oaep(
        kp.pkey, reinterpret_cast<const unsigned char*>(msg.data()),
        msg.size(), "SHA-256", &ct, &ct_len));

    ct[0] ^= 0xFF;

    unsigned char* pt = nullptr;
    std::size_t pt_len = 0;
    CHECK(!rsa_oaep_lab::decrypt_oaep(kp.pkey, ct, ct_len, "SHA-256",
                                      &pt, &pt_len));

    rsa_oaep_lab::free_buffer(ct);
    rsa_oaep_lab::free_keypair(kp);
}

void test_boundary_lengths() {
    rsa_oaep_lab::KeyPair kp;
    CHECK(rsa_oaep_lab::generate_rsa_keypair(kp, 2048));

    const std::size_t max_len = rsa_oaep_lab::max_plaintext_len(2048, "SHA-256");
    const std::size_t lens[] = {0, 1, max_len, max_len + 1};
    for (std::size_t len : lens) {
        std::vector<unsigned char> pt_in(len, 'z');
        unsigned char* ct = nullptr;
        std::size_t ct_len = 0;
        bool enc_ok = rsa_oaep_lab::encrypt_oaep(
            kp.pkey, pt_in.data(), pt_in.size(), "SHA-256", &ct, &ct_len);
        if (len == 0 || len == 1 || len == max_len) {
            CHECK(enc_ok);
        }
        if (len == max_len + 1) {
            CHECK(!enc_ok);
        }
        if (enc_ok) {
            unsigned char* pt = nullptr;
            std::size_t pt_len = 0;
            CHECK(rsa_oaep_lab::decrypt_oaep(kp.pkey, ct, ct_len, "SHA-256",
                                             &pt, &pt_len));
            CHECK_EQ(pt_len, len);
            rsa_oaep_lab::free_buffer_secure(pt, pt_len);
            rsa_oaep_lab::free_buffer(ct);
        }
    }
    rsa_oaep_lab::free_keypair(kp);
}

}  // namespace

int main() {
    test_roundtrip_100();
    test_same_plaintext_diff_ciphertext();
    test_too_long_plaintext();
    test_wrong_private_key();
    test_corrupted_ciphertext();
    test_boundary_lengths();

    std::printf("PASSED: %d, FAILED: %d\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
