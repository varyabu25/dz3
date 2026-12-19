#include "rsa_oaep.h"

#include <cstdlib>
#include <cstring>
#include <openssl/err.h>
#include <openssl/rsa.h>
#include <openssl/crypto.h>

namespace rsa_oaep_lab {

namespace {

const EVP_MD* resolve_md(const char* md_name) {
    if (md_name == nullptr) return nullptr;
    if (std::strcmp(md_name, "SHA-256") == 0) return EVP_sha256();
    if (std::strcmp(md_name, "SHA-1") == 0) return EVP_sha1();
    return nullptr;
}

bool is_valid_md(const char* md_name) {
    if (md_name == nullptr) return false;
    return std::strcmp(md_name, "SHA-256") == 0 ||
           std::strcmp(md_name, "SHA-1") == 0;
}

}  // namespace

bool generate_rsa_keypair(KeyPair& out, int bits) {
    out.pkey = nullptr;
    if (bits != 2048 && bits != 3072) return false;

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
    if (ctx == nullptr) return false;

    bool ok = false;
    if (EVP_PKEY_keygen_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) > 0 &&
        EVP_PKEY_generate(ctx, &out.pkey) > 0) {
        ok = true;
    }
    EVP_PKEY_CTX_free(ctx);
    if (!ok) out.pkey = nullptr;
    return ok;
}

void free_keypair(KeyPair& kp) {
    if (kp.pkey != nullptr) {
        EVP_PKEY_free(kp.pkey);
        kp.pkey = nullptr;
    }
}

std::size_t max_plaintext_len(int key_bits, const char* md_name) {
    if (key_bits <= 0) return 0;
    if (!is_valid_md(md_name)) return 0;
    const EVP_MD* md = resolve_md(md_name);
    if (md == nullptr) return 0;
    const int hash_len = EVP_MD_get_size(md);
    if (hash_len <= 0) return 0;
    const std::size_t key_bytes = static_cast<std::size_t>(key_bits / 8);
    const std::size_t overhead = 2 * static_cast<std::size_t>(hash_len) + 2;
    if (key_bytes <= overhead) return 0;
    return key_bytes - overhead;
}

bool encrypt_oaep(const EVP_PKEY* pkey,
                  const unsigned char* plaintext, std::size_t plaintext_len,
                  const char* md_name,
                  unsigned char** ciphertext, std::size_t* ciphertext_len) {
    if (ciphertext == nullptr || ciphertext_len == nullptr) return false;
    *ciphertext = nullptr;
    *ciphertext_len = 0;
    if (pkey == nullptr) return false;
    if (!is_valid_md(md_name)) return false;
    if (plaintext == nullptr && plaintext_len != 0) return false;

    const EVP_MD* md = resolve_md(md_name);
    if (md == nullptr) return false;

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, const_cast<EVP_PKEY*>(pkey), nullptr);
    if (ctx == nullptr) return false;

    bool ok = false;
    unsigned char* buf = nullptr;
    std::size_t outlen = 0;

    if (EVP_PKEY_encrypt_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) > 0 &&
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md) > 0 &&
        EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, md) > 0 &&
        EVP_PKEY_encrypt(ctx, nullptr, &outlen, plaintext, plaintext_len) > 0) {
        buf = static_cast<unsigned char*>(std::malloc(outlen));
        if (buf != nullptr &&
            EVP_PKEY_encrypt(ctx, buf, &outlen, plaintext, plaintext_len) > 0) {
            ok = true;
        }
    }
    EVP_PKEY_CTX_free(ctx);

    if (ok) {
        *ciphertext = buf;
        *ciphertext_len = outlen;
    } else {
        std::free(buf);
    }
    return ok;
}

bool decrypt_oaep(const EVP_PKEY* pkey,
                  const unsigned char* ciphertext, std::size_t ciphertext_len,
                  const char* md_name,
                  unsigned char** plaintext, std::size_t* plaintext_len) {
    if (plaintext == nullptr || plaintext_len == nullptr) return false;
    *plaintext = nullptr;
    *plaintext_len = 0;
    if (pkey == nullptr || ciphertext == nullptr || ciphertext_len == 0) return false;
    if (!is_valid_md(md_name)) return false;

    const EVP_MD* md = resolve_md(md_name);
    if (md == nullptr) return false;

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, const_cast<EVP_PKEY*>(pkey), nullptr);
    if (ctx == nullptr) return false;

    bool ok = false;
    unsigned char* buf = nullptr;
    std::size_t outlen = 0;

    if (EVP_PKEY_decrypt_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) > 0 &&
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md) > 0 &&
        EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, md) > 0 &&
        EVP_PKEY_decrypt(ctx, nullptr, &outlen, ciphertext, ciphertext_len) > 0) {
        buf = static_cast<unsigned char*>(std::malloc(outlen));
        if (buf != nullptr &&
            EVP_PKEY_decrypt(ctx, buf, &outlen, ciphertext, ciphertext_len) > 0) {
            ok = true;
        }
    }
    EVP_PKEY_CTX_free(ctx);

    if (ok) {
        *plaintext = buf;
        *plaintext_len = outlen;
    } else {
        std::free(buf);
    }
    return ok;
}

void free_buffer(unsigned char* buf) {
    std::free(buf);
}

void free_buffer_secure(unsigned char* buf, std::size_t len) {
    if (buf != nullptr && len > 0) {
        OPENSSL_cleanse(buf, len);
    }
    std::free(buf);
}

}  // namespace rsa_oaep_lab
