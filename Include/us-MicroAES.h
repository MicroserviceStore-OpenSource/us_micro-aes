#ifndef US_MICROAES_H
#define US_MICROAES_H

#include "uService.h"

/*
 * Default Status
 */
typedef enum
{
    usStatus_Success = 0,
    /* Operation not defined or the access not granted */
    usStatus_InvalidOperation,
    /* Timeout occurred during the opereration */
    usStatus_Timeout,
    /* Microservice does not have any available session */
    usStatus_NoSessionSlotAvailable,
    /* Request to an invalid session */
    usStatus_InvalidSession,
    /* Invalid Parameter - Insufficient Input or Output Size  */
    usStatus_InvalidParam_UnsufficientSize,
    /* Invalid Parameter - Input or Output exceeds the allowed capacity  */
    usStatus_InvalidParam_SizeExceedAllowed,
    /* The developer can defines custom statuses */
    usStatus_CustomStart = 32
} usStatus;

/*
 * ============================================================================
 *  us-MicroAES Public API
 * ============================================================================
 *
 *  This Microservice wraps the "micro-AES" library (polfosol/micro-AES).
 *
 *  KEY LENGTH:
 *      This Microservice is configured for AES-256 (32-byte keys). All keys
 *      passed to the API functions must therefore be exactly 32 bytes long.
 *
 *  SESSION MODEL:
 *      Only ONE session is served at a time. A caller must first acquire the
 *      session with us_MicroAES_AcquireSession() (providing its 32-byte key)
 *      and must release it with us_MicroAES_ReleaseSession() when finished.
 *      While a session is held by a caller, requests from any other caller
 *      are rejected with usStatus_InvalidSession. The key given at acquire
 *      time is stored inside the Microservice and reused by all subsequent
 *      operations of that session.
 *
 *  BUFFER SIZE LIMITATION:
 *      Requests/responses are exchanged through a fixed IPC package whose
 *      total size can not exceed 252 bytes (8 bytes header + 244 bytes
 *      payload). Because each operation payload also carries auxiliary fields
 *      (IV / nonce / tag / lengths), the maximum plaintext/ciphertext data
 *      that can be processed in a single call is:
 *
 *          US_MICROAES_MAX_DATA_SIZE (see below)
 *
 *      Callers must split larger buffers themselves. Passing a data length
 *      greater than US_MICROAES_MAX_DATA_SIZE returns
 *      usStatus_InvalidParam_SizeExceedAllowed.
 * ============================================================================
 */

/* AES fixed sizes */
#define US_MICROAES_KEY_SIZE        (16u)   /* AES-128 key size in bytes  */
#define US_MICROAES_BLOCK_SIZE      (16u)   /* AES block size in bytes    */

/* Maximum data buffer that fits into a single request/response package.    */
/* Payload budget is 244 bytes. The largest auxiliary overhead among the    */
/* supported operations is used to derive this constant.                    */
#define US_MICROAES_MAX_DATA_SIZE   (192u)

/*
 * Initialise the Microservice user library. Must be called once before any
 * other API function.
 */
SysStatus us_MicroAES_Initialise(void);

/*
 * Acquire the (single) session and register the 32-byte AES-256 key that
 * will be used by all subsequent operations of this session.
 *
 * Returns:
 *   0                                on success
 *   non-zero (usStatus)              on failure (e.g. session already taken)
 */
uint8_t us_MicroAES_AcquireSession(const uint8_t* key);

/*
 * Release the previously acquired session and clear the stored key.
 *
 * Returns:
 *   0                                on success
 *   non-zero (usStatus)              on failure
 */
uint8_t us_MicroAES_ReleaseSession(void);

/*
 * AES-ECB (Electronic Codebook)
 *   dataLen must be a multiple of US_MICROAES_BLOCK_SIZE and
 *   <= US_MICROAES_MAX_DATA_SIZE.
 * Returns 0 on success.
 */
uint8_t us_MicroAES_ECB_encrypt(const uint8_t* pntxt, const size_t dataLen, uint8_t* crtxt);
uint8_t us_MicroAES_ECB_decrypt(const uint8_t* crtxt, const size_t dataLen, uint8_t* pntxt);

/*
 * AES-CBC (Cipher Block Chaining), with CTS for non block-aligned inputs.
 *   iv    : 16-byte initialisation vector.
 *   dataLen <= US_MICROAES_MAX_DATA_SIZE.
 * Returns 0 on success, non-zero on failure.
 */
uint8_t us_MicroAES_CBC_encrypt(const uint8_t* iv, const uint8_t* pntxt, const size_t dataLen, uint8_t* crtxt);
uint8_t us_MicroAES_CBC_decrypt(const uint8_t* iv, const uint8_t* crtxt, const size_t dataLen, uint8_t* pntxt);

/*
 * AES-CFB (Cipher Feedback)
 *   iv    : 16-byte initialisation vector.
 *   dataLen <= US_MICROAES_MAX_DATA_SIZE.
 */
uint8_t us_MicroAES_CFB_encrypt(const uint8_t* iv, const uint8_t* pntxt, const size_t dataLen, uint8_t* crtxt);
uint8_t us_MicroAES_CFB_decrypt(const uint8_t* iv, const uint8_t* crtxt, const size_t dataLen, uint8_t* pntxt);

/*
 * AES-OFB (Output Feedback)
 *   iv    : 16-byte initialisation vector.
 *   dataLen <= US_MICROAES_MAX_DATA_SIZE.
 */
uint8_t us_MicroAES_OFB_encrypt(const uint8_t* iv, const uint8_t* pntxt, const size_t dataLen, uint8_t* crtxt);
uint8_t us_MicroAES_OFB_decrypt(const uint8_t* iv, const uint8_t* crtxt, const size_t dataLen, uint8_t* pntxt);

/*
 * AES-CTR (Counter mode)
 *   iv    : 16-byte counter block / nonce.
 *   dataLen <= US_MICROAES_MAX_DATA_SIZE.
 */
uint8_t us_MicroAES_CTR_encrypt(const uint8_t* iv, const uint8_t* pntxt, const size_t dataLen, uint8_t* crtxt);
uint8_t us_MicroAES_CTR_decrypt(const uint8_t* iv, const uint8_t* crtxt, const size_t dataLen, uint8_t* pntxt);

#endif /* US_MICROAES_H */