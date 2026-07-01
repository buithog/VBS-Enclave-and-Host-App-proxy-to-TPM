#pragma once

//
// tpm2_defs.h
//
// Hand-rolled TPM 2.0 constants and type definitions used by the enclave's
// TPM transport. No TPM SDK dependency: every value below is taken directly
// from the TCG "Trusted Platform Module Library Specification, Family 2.0"
// (Part 2: Structures). Relevant section/table numbers are cited inline.
//
// Only the subset required by this PoC is defined:
//   TPM2_StartAuthSession, TPM2_CreatePrimary, TPM2_RSA_Decrypt, TPM2_FlushContext
// and the HMAC/AES-CFB session machinery around them.
//

#include <stdint.h>

// =====================================================================
//  Fixed-size integer aliases matching the TPM 2.0 type names.
//  (TPM 2.0 Part 2, Table 3)
// =====================================================================
typedef uint8_t  BYTE;
typedef uint16_t UINT16;
typedef uint32_t UINT32;

// =====================================================================
//  TPM algorithm identifiers (Part 2, Table 9: Algorithm Registry)
// =====================================================================
#define TPM_ALG_ERROR      0x0000
#define TPM_ALG_RSA        0x0001
#define TPM_ALG_SHA1       0x0004
#define TPM_ALG_HMAC       0x0005
#define TPM_ALG_AES        0x0006
#define TPM_ALG_MGF1       0x0007
#define TPM_ALG_KEYEDHASH  0x0008
#define TPM_ALG_XOR        0x000A
#define TPM_ALG_SHA256     0x000B
#define TPM_ALG_SHA384     0x000C
#define TPM_ALG_SHA512     0x000D
#define TPM_ALG_NULL       0x0010
#define TPM_ALG_SM3_256    0x0012
#define TPM_ALG_ECC        0x0023
#define TPM_ALG_SYMCIPHER  0x0025
#define TPM_ALG_RSAES      0x0015
#define TPM_ALG_RSASSA     0x0014
#define TPM_ALG_RSAPSS     0x0016
#define TPM_ALG_OAEP       0x0017
#define TPM_ALG_CFB        0x0043   // symmetric mode (Part 2, Table 9)
#define TPM_ALG_OFB        0x0041
#define TPM_ALG_CBC        0x0042
#define TPM_ALG_ECB        0x0044

// Hash digest sizes (bytes).
#define TPM_SHA256_DIGEST_SIZE 32
#define TPM_SHA1_DIGEST_SIZE   20

// AES key sizes (bits -> bytes).
#define TPM_AES_128_KEY_BITS  128
#define TPM_AES_128_KEY_BYTES 16
#define TPM_AES_BLOCK_BYTES   16

// RSA key sizes.
#define TPM_RSA_2048_KEY_BITS  2048
#define TPM_RSA_2048_KEY_BYTES 256

// =====================================================================
//  TPM handle types and reserved handles (Part 2, 5.3 / Table 11)
// =====================================================================
#define TPM_RH_OWNER        0x40000001u
#define TPM_RH_NULL         0x40000007u
#define TPM_RH_PW           0x40000009u   // password session pseudo-handle
#define TPM_RH_ENDORSEMENT  0x4000000Bu
#define TPM_RH_PLATFORM     0x4000000Cu
#define TPM_HT_HMAC_SESSION 0x02u
#define TPM_HT_TRANSIENT    0x80u

// =====================================================================
//  TPM command codes (Part 2, Table 16: TPMA_CC / command index)
// =====================================================================
#define TPM_CC_StartAuthSession 0x00000147u
#define TPM_CC_CreatePrimary    0x00000131u
#define TPM_CC_RSA_Decrypt      0x00000159u
#define TPM_CC_FlushContext     0x00000165u
#define TPM_CC_RSA_Encrypt      0x00000174u

// =====================================================================
//  Response codes (Part 2, 9.5: TPM_RC values)
// =====================================================================
#define TPM_RC_SUCCESS        0x00000000u
#define TPM_RC_INITIALIZE     0x00000100u
#define TPM_RC_FAILURE        0x00000101u
#define TPM_RC_SEQUENCE       0x00000103u
#define TPM_RC_PRIVATE        0x0000010Bu
#define TPM_RC_DISABLED       0x00000120u
#define TPM_RC_EXCLUSIVE      0x0000012Eu
#define TPM_RC_AUTH_FAIL      0x0000098Eu
#define TPM_RC_BAD_AUTH       0x0000098Du
#define TPM_RC_AUTH_MISSING   0x00000248u
#define TPM_RC_AUTH_UNNEEDED  0x00000249u
#define TPM_RC_COULD_NOT_LOAD 0x0000024Du
#define TPM_RC_VALUE          0x00000184u
#define TPM_RC_SCHEME         0x00000226u
#define TPM_RC_SIZE           0x00000195u
#define TPM_RC_SYMMETRIC      0x00000253u
#define TPM_RC_HANDLE         0x0000028Bu
#define TPM_RC_LAYER_MASK     0x0000FF00u
#define TPM_RC_FMT1_MASK      0x000000FFu
#define TPM_RC_WARN_MASK      0x00000900u

// =====================================================================
//  Session types (TPM_SE, Part 2, Table 27)
// =====================================================================
#define TPM_SE_HMAC   0x00
#define TPM_SE_POLICY 0x01
#define TPM_SE_TRIAL  0x03

// =====================================================================
//  TPMA_SESSION bits (Part 2, 10.7: sessionAttributes)
// =====================================================================
#define TPMA_SESSION_CONTINUESESSION 0x00000001u
#define TPMA_SESSION_AUDITONLY       0x00000004u
#define TPMA_SESSION_DECRYPT         0x00000020u
#define TPMA_SESSION_ENCRYPT         0x00000040u
#define TPMA_SESSION_AUDIT           0x00000080u

// =====================================================================
//  TPMA_OBJECT bits (Part 2, 8.3.2: objectAttributes)
// =====================================================================
#define TPMA_OBJECT_FIXEDTPM            0x00000002u
#define TPMA_OBJECT_STCLEAR              0x00000004u
#define TPMA_OBJECT_FIXEDPARENT          0x00000010u
#define TPMA_OBJECT_SENSITIVEDATACREATE  0x00000020u
#define TPMA_OBJECT_USERWITHAUTH         0x00000040u
#define TPMA_OBJECT_ADMINWITHPOLICY      0x00000080u
#define TPMA_OBJECT_NODA                 0x00000400u
#define TPMA_OBJECT_ENCRYPTEDDUPLICATION 0x00000800u
#define TPMA_OBJECT_RESTRICTED           0x00010000u
#define TPMA_OBJECT_DECRYPT              0x00020000u
#define TPMA_OBJECT_SIGN                 0x00040000u

// =====================================================================
//  Generated/structure constants used in TPM2B_PUBLIC templates.
// =====================================================================

// The 2-byte "size" prefix that precedes every TPM2B_* value.
#define TPM2B_PREFIX_SIZE 2

// Maximum size of a TPM2B_PUBLIC_KEY_RSA (RSA modulus / message) in bytes.
#define MAX_RSA_KEY_BYTES 512

// OAEP label used when wrapping the session SALT to an RSA key.
// TPM 2.0 Part 1, "RSA Encryption of Salt" uses the label "SECRET".
// The label is a null-terminated ASCII string per the TPM conventions.
#define TPM_SALT_OAEP_LABEL "SECRET"

// Nonce/salt sizes used by this PoC (SHA-256 session -> 32-byte nonces).
#define TPM_NONCE_SIZE_BYTES 32
#define TPM_SALT_SIZE_BYTES   32
