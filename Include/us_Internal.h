#ifndef __US_INTERNAL_H
#define __US_INTERNAL_H

#include "uService.h"

#include "us-MicroAES.h"

#include "micro-AES/micro_aes.h"

/*
 * Operations supported by this Microservice.
 */
typedef enum
{
    usOp_AcquireSession = 0,
    usOp_ReleaseSession,
    usOp_ECB_encrypt,
    usOp_ECB_decrypt,
    usOp_CBC_encrypt,
    usOp_CBC_decrypt,
    usOp_CFB_encrypt,
    usOp_CFB_decrypt,
    usOp_OFB_encrypt,
    usOp_OFB_decrypt,
    usOp_CTR_encrypt,
    usOp_CTR_decrypt
} usOperations;

/*
 * Request Package
 */
typedef struct
{
    uServicePackageHeader header;

    union
    {
        /* usOp_AcquireSession */
        struct
        {
            uint8_t key[US_MICROAES_KEY_SIZE];
        } acquire;

        /* usOp_ReleaseSession : no input */

        /* usOp_ECB_encrypt / usOp_ECB_decrypt */
        struct
        {
            size_t  dataLen;
            uint8_t data[US_MICROAES_MAX_DATA_SIZE];
        } ecb;

        /* usOp_CBC_encrypt / usOp_CBC_decrypt */
        struct
        {
            uint8_t iv[US_MICROAES_BLOCK_SIZE];
            size_t  dataLen;
            uint8_t data[US_MICROAES_MAX_DATA_SIZE];
        } cbc;

        /* usOp_CFB_encrypt / usOp_CFB_decrypt */
        struct
        {
            uint8_t iv[US_MICROAES_BLOCK_SIZE];
            size_t  dataLen;
            uint8_t data[US_MICROAES_MAX_DATA_SIZE];
        } cfb;

        /* usOp_OFB_encrypt / usOp_OFB_decrypt */
        struct
        {
            uint8_t iv[US_MICROAES_BLOCK_SIZE];
            size_t  dataLen;
            uint8_t data[US_MICROAES_MAX_DATA_SIZE];
        } ofb;

        /* usOp_CTR_encrypt / usOp_CTR_decrypt */
        struct
        {
            uint8_t iv[US_MICROAES_BLOCK_SIZE];
            size_t  dataLen;
            uint8_t data[US_MICROAES_MAX_DATA_SIZE];
        } ctr;
    } payload;
} usRequestPackage;

/*
 * Response Package
 */
typedef struct
{
    uServicePackageHeader header;

    union
    {
        /* usOp_ECB_encrypt / usOp_ECB_decrypt */
        struct
        {
            size_t  dataLen;
            uint8_t data[US_MICROAES_MAX_DATA_SIZE];
        } ecb;

        /* usOp_CBC_encrypt / usOp_CBC_decrypt */
        struct
        {
            size_t  dataLen;
            uint8_t data[US_MICROAES_MAX_DATA_SIZE];
        } cbc;

        /* usOp_CFB_encrypt / usOp_CFB_decrypt */
        struct
        {
            size_t  dataLen;
            uint8_t data[US_MICROAES_MAX_DATA_SIZE];
        } cfb;

        /* usOp_OFB_encrypt / usOp_OFB_decrypt */
        struct
        {
            size_t  dataLen;
            uint8_t data[US_MICROAES_MAX_DATA_SIZE];
        } ofb;

        /* usOp_CTR_encrypt / usOp_CTR_decrypt */
        struct
        {
            size_t  dataLen;
            uint8_t data[US_MICROAES_MAX_DATA_SIZE];
        } ctr;
    } payload;
} usResponsePackage;

extern void us_memcpy(void* destination, const void* source, size_t length);
extern void us_memset(void* destination, uint8_t value, size_t length);
extern int us_memcmp(const void* ptr1, const void* ptr2, size_t length);

#endif /* __US_INTERNAL_H */
