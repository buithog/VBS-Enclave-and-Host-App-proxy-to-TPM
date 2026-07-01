//
// tpm_crypto.cpp — bcrypt-backed TPM 2.0 crypto primitives (enclave side).
//
#include <winenclave.h>
#include <bcrypt.h>
#include <string.h>
#include <stdlib.h>

#include "tpm_crypto.h"

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif

#define NT_OK(s) ((s) == STATUS_SUCCESS)

namespace tpmc {

// =====================================================================
//  Random
// =====================================================================
void Random(void* buf, uint32_t len)
{
    BCryptGenRandom(nullptr,
                    reinterpret_cast<PUCHAR>(buf), len,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG);
}

// =====================================================================
//  SHA-256 one-shot
// =====================================================================
void Sha256(const void* data, uint32_t len, uint8_t out32[TPM_SHA256_DIGEST_SIZE])
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (!NT_OK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
        // Catastrophic: zero output so callers can detect failure.
        memset(out32, 0, TPM_SHA256_DIGEST_SIZE);
        return;
    }
    BCryptHash(alg, nullptr, 0,
               reinterpret_cast<PUCHAR>(const_cast<void*>(data)), len,
               out32, TPM_SHA256_DIGEST_SIZE);
    BCryptCloseAlgorithmProvider(alg, 0);
}

// =====================================================================
//  Streaming SHA-256
// =====================================================================
Sha256Hash::Sha256Hash() : m_alg(nullptr), m_hash(nullptr), m_ok(false)
{
    memset(m_obj, 0, sizeof(m_obj));
    if (!NT_OK(BCryptOpenAlgorithmProvider(
            reinterpret_cast<BCRYPT_ALG_HANDLE*>(&m_alg),
            BCRYPT_SHA256_ALGORITHM, nullptr, 0)))
        return;
    DWORD objLen = 0, dummy = 0;
    if (!NT_OK(BCryptGetProperty(reinterpret_cast<BCRYPT_ALG_HANDLE>(m_alg),
            BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &dummy, 0)) ||
        objLen > sizeof(m_obj))
    {
        BCryptCloseAlgorithmProvider(reinterpret_cast<BCRYPT_ALG_HANDLE>(m_alg), 0);
        m_alg = nullptr;
        return;
    }
    if (!NT_OK(BCryptCreateHash(reinterpret_cast<BCRYPT_ALG_HANDLE>(m_alg),
            reinterpret_cast<BCRYPT_HASH_HANDLE*>(&m_hash), m_obj, objLen,
            nullptr, 0, 0)))
    {
        BCryptCloseAlgorithmProvider(reinterpret_cast<BCRYPT_ALG_HANDLE>(m_alg), 0);
        m_alg = nullptr;
        return;
    }
    m_ok = true;
}

void Sha256Hash::Update(const void* data, uint32_t len)
{
    if (!m_ok) return;
    BCryptHashData(reinterpret_cast<BCRYPT_HASH_HANDLE>(m_hash),
                   reinterpret_cast<PUCHAR>(const_cast<void*>(data)), len, 0);
}

void Sha256Hash::Finish(uint8_t out32[TPM_SHA256_DIGEST_SIZE])
{
    if (m_ok) {
        BCryptFinishHash(reinterpret_cast<BCRYPT_HASH_HANDLE>(m_hash),
                         out32, TPM_SHA256_DIGEST_SIZE, 0);
        BCryptDestroyHash(reinterpret_cast<BCRYPT_HASH_HANDLE>(m_hash));
        m_hash = nullptr;
    } else {
        memset(out32, 0, TPM_SHA256_DIGEST_SIZE);
    }
    if (m_alg) {
        BCryptCloseAlgorithmProvider(reinterpret_cast<BCRYPT_ALG_HANDLE>(m_alg), 0);
        m_alg = nullptr;
    }
    m_ok = false;
}

// =====================================================================
//  HMAC-SHA-256
// =====================================================================
void HmacSha256(const void* key, uint32_t keyLen,
                const void* data, uint32_t dataLen,
                uint8_t out32[TPM_SHA256_DIGEST_SIZE])
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (!NT_OK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr,
                                           BCRYPT_ALG_HANDLE_HMAC_FLAG))) {
        memset(out32, 0, TPM_SHA256_DIGEST_SIZE);
        return;
    }
    BCryptHash(alg,
               reinterpret_cast<PUCHAR>(const_cast<void*>(key)), keyLen,
               reinterpret_cast<PUCHAR>(const_cast<void*>(data)), dataLen,
               out32, TPM_SHA256_DIGEST_SIZE);
    BCryptCloseAlgorithmProvider(alg, 0);
}

void HmacSha256Parts(const void* key, uint32_t keyLen,
                     const uint8_t* const parts[], const uint32_t lens[],
                     uint32_t nParts,
                     uint8_t out32[TPM_SHA256_DIGEST_SIZE])
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    uint8_t obj[256];
    if (!NT_OK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr,
                                           BCRYPT_ALG_HANDLE_HMAC_FLAG))) {
        memset(out32, 0, TPM_SHA256_DIGEST_SIZE);
        return;
    }
    DWORD objLen = 0, dummy = 0;
    bool ok = NT_OK(BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &dummy, 0)) &&
              objLen <= sizeof(obj);
    if (!ok) { memset(out32, 0, TPM_SHA256_DIGEST_SIZE); BCryptCloseAlgorithmProvider(alg, 0); return; }
    ok = NT_OK(BCryptCreateHash(alg, &hHash, obj, objLen,
                reinterpret_cast<PUCHAR>(const_cast<void*>(key)), keyLen, 0));
    if (!ok) { memset(out32, 0, TPM_SHA256_DIGEST_SIZE); BCryptCloseAlgorithmProvider(alg, 0); return; }
    for (uint32_t i = 0; i < nParts; ++i) {
        if (lens[i]) {
            BCryptHashData(hHash,
                reinterpret_cast<PUCHAR>(const_cast<uint8_t*>(parts[i])), lens[i], 0);
        }
    }
    BCryptFinishHash(hHash, out32, TPM_SHA256_DIGEST_SIZE, 0);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(alg, 0);
}

// =====================================================================
//  KDFa  (TPM 2.0 Part 1, 11.4.10.3)
// =====================================================================
void KDFa(const void* seed, uint32_t seedLen,
          const char* label, uint32_t labelLen,
          const void* contextU, uint32_t cuLen,
          const void* contextV, uint32_t cvLen,
          uint32_t outBits,
          uint8_t* out)
{
    const uint32_t outBytes = outBits / 8;
    const uint32_t blocks = (outBytes + TPM_SHA256_DIGEST_SIZE - 1) / TPM_SHA256_DIGEST_SIZE;

    // Per-block HMAC input layout:
    //   counter(4, BE) || label(labelLen) || 0x00 ||
    //   contextU(cuLen) || contextV(cvLen) || outBits(4, BE)
    const uint32_t kBufCap = 4 + 16 + 1 + 64 + 64 + 4;
    uint8_t buf[kBufCap];
    uint32_t done = 0;

    for (uint32_t i = 1; i <= blocks; ++i) {
        uint32_t off = 0;
        // counter (big-endian)
        buf[off++] = (uint8_t)((i >> 24) & 0xFF);
        buf[off++] = (uint8_t)((i >> 16) & 0xFF);
        buf[off++] = (uint8_t)((i >> 8) & 0xFF);
        buf[off++] = (uint8_t)(i & 0xFF);
        // label octets (no NUL)
        if (labelLen) memcpy(buf + off, label, labelLen);
        off += labelLen;
        // 0x00 separator
        buf[off++] = 0x00;
        // contextU
        if (cuLen) memcpy(buf + off, contextU, cuLen);
        off += cuLen;
        // contextV
        if (cvLen) memcpy(buf + off, contextV, cvLen);
        off += cvLen;
        // outBits (big-endian)
        buf[off++] = (uint8_t)((outBits >> 24) & 0xFF);
        buf[off++] = (uint8_t)((outBits >> 16) & 0xFF);
        buf[off++] = (uint8_t)((outBits >> 8) & 0xFF);
        buf[off++] = (uint8_t)(outBits & 0xFF);

        uint8_t block[TPM_SHA256_DIGEST_SIZE];
        HmacSha256(seed, seedLen, buf, off, block);

        uint32_t take = (outBytes - done < TPM_SHA256_DIGEST_SIZE)
                        ? (outBytes - done) : TPM_SHA256_DIGEST_SIZE;
        memcpy(out + done, block, take);
        done += take;
    }
}

// =====================================================================
//  AES-128-CFB (full 128-bit block feedback)
// =====================================================================
static bool AesCfbCommon(bool encrypt,
                         const uint8_t key[TPM_AES_128_KEY_BYTES],
                         const uint8_t iv[TPM_AES_BLOCK_BYTES],
                         const void* in, uint32_t len, void* out)
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    if (!NT_OK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0)))
        return false;
    static const wchar_t kCfb[] = L"ChainingModeCFB";
    if (!NT_OK(BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
            reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(kCfb)),
            sizeof(kCfb), 0))) {
        BCryptCloseAlgorithmProvider(alg, 0); return false;
    }
    NTSTATUS s = BCryptGenerateSymmetricKey(alg, &hKey, nullptr, 0,
                const_cast<PUCHAR>(const_cast<uint8_t*>(key)),
                TPM_AES_128_KEY_BYTES, 0);
    if (!NT_OK(s)) { BCryptCloseAlgorithmProvider(alg, 0); return false; }

    // CFB is a stream mode: output length == input length, no padding.
    uint8_t ivCopy[TPM_AES_BLOCK_BYTES];
    memcpy(ivCopy, iv, TPM_AES_BLOCK_BYTES);

    ULONG result = 0;
    s = encrypt
        ? BCryptEncrypt(hKey,
              reinterpret_cast<PUCHAR>(const_cast<void*>(in)), len, nullptr,
              ivCopy, TPM_AES_BLOCK_BYTES,
              reinterpret_cast<PUCHAR>(out), len, &result, 0)
        : BCryptDecrypt(hKey,
              reinterpret_cast<PUCHAR>(const_cast<void*>(in)), len, nullptr,
              ivCopy, TPM_AES_BLOCK_BYTES,
              reinterpret_cast<PUCHAR>(out), len, &result, 0);

    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(alg, 0);
    return NT_OK(s) && result == len;
}

bool Aes128CfbEncrypt(const uint8_t key[TPM_AES_128_KEY_BYTES],
                      const uint8_t iv[TPM_AES_BLOCK_BYTES],
                      const void* in, uint32_t len, void* out)
{
    return AesCfbCommon(true, key, iv, in, len, out);
}

bool Aes128CfbDecrypt(const uint8_t key[TPM_AES_128_KEY_BYTES],
                      const uint8_t iv[TPM_AES_BLOCK_BYTES],
                      const void* in, uint32_t len, void* out)
{
    return AesCfbCommon(false, key, iv, in, len, out);
}

// =====================================================================
//  RSA-OAEP encryption to a TPM public RSA key (modulus big-endian)
// =====================================================================
#pragma pack(push, 1)
struct CngRsaPublicBlob {
    ULONG Magic;        // BCRYPT_RSAPUBLIC_MAGIC
    ULONG BitLength;    // modulus bit length
    ULONG cbPublicExp;  // bytes of exponent that follow
    ULONG cbModulus;    // bytes of modulus that follow
    ULONG cbPrime1;     // 0 for public-only
    ULONG cbPrime2;     // 0 for public-only
};
#pragma pack(pop)

bool RsaOaepEncrypt(const uint8_t* modulus, uint32_t modulusLen,
                    const void* label, uint32_t labelLen,
                    const void* plain, uint32_t plainLen,
                    uint8_t* out, uint32_t outCap, uint32_t* outLen)
{
    *outLen = 0;
    if (modulusLen == 0 || outCap < modulusLen) return false;

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    if (!NT_OK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_ALGORITHM, nullptr, 0)))
        return false;

    // Build BCRYPT_RSAKEY_BLOB: header + exponent(3) + modulus(modulusLen).
    const uint8_t exp[3] = { 0x01, 0x00, 0x01 }; // 65537, big-endian
    const uint32_t blobSize = sizeof(CngRsaPublicBlob) + 3 + modulusLen;
    uint8_t* blob = static_cast<uint8_t*>(malloc(blobSize));
    if (!blob) { BCryptCloseAlgorithmProvider(alg, 0); return false; }

    CngRsaPublicBlob* hdr = reinterpret_cast<CngRsaPublicBlob*>(blob);
    hdr->Magic      = 0x31415352; // 'RSA1'
    hdr->BitLength  = modulusLen * 8;
    hdr->cbPublicExp = 3;
    hdr->cbModulus  = modulusLen;
    hdr->cbPrime1   = 0;
    hdr->cbPrime2   = 0;
    memcpy(blob + sizeof(CngRsaPublicBlob), exp, 3);
    memcpy(blob + sizeof(CngRsaPublicBlob) + 3, modulus, modulusLen);

    bool ok = false;
    if (NT_OK(BCryptImportKeyPair(alg, nullptr, BCRYPT_RSAPUBLIC_BLOB, &hKey,
            blob, blobSize, 0))) {
        BCRYPT_OAEP_PADDING_INFO pi;
        pi.pszAlgId = BCRYPT_SHA256_ALGORITHM;
        pi.pbLabel  = const_cast<PUCHAR>(reinterpret_cast<const uint8_t*>(label));
        pi.cbLabel  = labelLen;

        ULONG result = 0;
        if (NT_OK(BCryptEncrypt(hKey,
                reinterpret_cast<PUCHAR>(const_cast<void*>(plain)), plainLen,
                &pi, nullptr, 0,
                out, outCap, &result, BCRYPT_PAD_OAEP)) &&
            result == modulusLen) {
            *outLen = result;
            ok = true;
        }
        BCryptDestroyKey(hKey);
    }

    free(blob);
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

} // namespace tpmc
