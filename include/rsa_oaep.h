#pragma once

#include <cstddef>
#include <openssl/evp.h>

namespace rsa_oaep_lab {

struct KeyPair {
    EVP_PKEY* pkey = nullptr;
};

bool generate_rsa_keypair(KeyPair& out, int bits);
void free_keypair(KeyPair& kp);
std::size_t max_plaintext_len(int key_bits, const char* md_name);
bool encrypt_oaep(const EVP_PKEY* pkey,
                  const unsigned char* plaintext, std::size_t plaintext_len,
                  const char* md_name,
                  unsigned char** ciphertext, std::size_t* ciphertext_len);
bool decrypt_oaep(const EVP_PKEY* pkey,
                  const unsigned char* ciphertext, std::size_t ciphertext_len,
                  const char* md_name,
                  unsigned char** plaintext, std::size_t* plaintext_len);
void free_buffer(unsigned char* buf);
void free_buffer_secure(unsigned char* buf, std::size_t len);

}  // namespace rsa_oaep_lab
