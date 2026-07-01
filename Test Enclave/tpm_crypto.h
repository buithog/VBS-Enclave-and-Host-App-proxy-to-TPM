#pragma once

//
// tpm_crypto.h
//
// TPM 2.0 crypto primitives, all implemented on top of bcrypt.h
// (the only crypto provider available inside a VBS enclave).
//
//   - SHA-256 (streaming + one-shot)
//   - HMAC-SHA-256
//   - KDFa  (SP800-108 counter-mode KDF; TPM 2.0 Part 1, 11.4.10.3)
//   - AES-128-CFB (parameter encryption / decryption; full-block feedback)
//   - RSA-OAEP encryption to a TPM public RSA key (modulus big-endian)
//   - cryptographically secure random bytes
//
// No STL / no heap: fixed buffers only, so the enclave build is robust.
//

#include <stdint.h>
#include "tpm2_defs.h"

namespace tpmc {

// ---- Random --------------------------------------------------------------

// Fill buf with cryptographically secure random bytes (BCryptGenRandom).
void Random(void* buf, uint32_t len);

// ---- SHA-256 -------------------------------------------------------------

// One-shot SHA-256 over a single buffer. Writes 32 bytes to out32.
void Sha256(const void* data, uint32_t len, uint8_t out32[TPM_SHA256_DIGEST_SIZE]);

// Streaming SHA-256 for building cpHash / rpHash / entity Name over
// multiple contiguous buffers.
class Sha256Hash {
public:
    Sha256Hash();
    void Update(const void* data, uint32_t len);
    void Finish(uint8_t out32[TPM_SHA256_DIGEST_SIZE]);
private:
    void*  m_alg;     // BCRYPT_ALG_HANDLE
    void*  m_hash;    // BCRYPT_HASH_HANDLE
    uint8_t m_obj[256];
    bool   m_ok;
};

// ---- HMAC-SHA-256 --------------------------------------------------------

// HMAC-SHA-256 with a variable-length key over a single buffer.
void HmacSha256(const void* key, uint32_t keyLen,
                const void* data, uint32_t dataLen,
                uint8_t out32[TPM_SHA256_DIGEST_SIZE]);

// HMAC-SHA-256 over a sequence of (ptr,len) parts (convenient for the HMAC
// authorization value, which is computed over several concatenated fields).
void HmacSha256Parts(const void* key, uint32_t keyLen,
                     const uint8_t* const parts[], const uint32_t lens[],
                     uint32_t nParts,
                     uint8_t out32[TPM_SHA256_DIGEST_SIZE]);

// ---- KDFa ----------------------------------------------------------------

// TPM 2.0 KDFa (Part 1, 11.4.10.3), HMAC-SHA-256 based:
//
//   for counter = 1, 2, ... while output < outBits/8 bytes:
//       block = HMAC_sha256(seed,
//                           counter32 || label || 0x00 ||
//                           contextU || contextV || outBits32)
//   output = concatenation of blocks, truncated to outBits bits.
//
// `labelLen` is the label length WITHOUT the trailing NUL; KDFa appends a
// single 0x00 separator after the label octets (Part 1, 11.4.10.3).
//
// contextU/contextV are the two context buffers (e.g. nonceTPM / nonceCaller).
void KDFa(const void* seed, uint32_t seedLen,
          const char* label, uint32_t labelLen,
          const void* contextU, uint32_t cuLen,
          const void* contextV, uint32_t cvLen,
          uint32_t outBits,
          uint8_t* out);

// ---- AES-128-CFB (parameter encryption) ----------------------------------

// AES-128-CFB with full 128-bit block feedback. in and out may be the same
// buffer (in-place). len is arbitrary (CFB is a stream mode; length preserved).
//   Encrypt uses IV = the relevant nonce (nonceTPM for command params).
//   Decrypt uses IV = the relevant nonce (nonceCaller for response params).
bool Aes128CfbEncrypt(const uint8_t key[TPM_AES_128_KEY_BYTES],
                      const uint8_t iv[TPM_AES_BLOCK_BYTES],
                      const void* in, uint32_t len, void* out);
bool Aes128CfbDecrypt(const uint8_t key[TPM_AES_128_KEY_BYTES],
                      const uint8_t iv[TPM_AES_BLOCK_BYTES],
                      const void* in, uint32_t len, void* out);

// ---- RSA-OAEP ------------------------------------------------------------

// RSA-OAEP encryption to a TPM public RSA key. The public modulus is given
// in TPM big-endian byte order; the fixed exponent 65537 is assumed
// (standard TPM primary key exponent).
//
//   label    OAEP label octets (no trailing NUL unless caller includes it)
//   plain    plaintext to wrap (must be < modulusLen - 2*hashLen - 2)
//   out      receives the modulus-sized ciphertext
//   *outLen  set to modulusLen on success
//
// Returns true on success.
bool RsaOaepEncrypt(const uint8_t* modulus, uint32_t modulusLen,
                    const void* label, uint32_t labelLen,
                    const void* plain, uint32_t plainLen,
                    uint8_t* out, uint32_t outCap, uint32_t* outLen);

} // namespace tpmc
