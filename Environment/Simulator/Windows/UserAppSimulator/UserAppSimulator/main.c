/* Enable all the log levels */
#define LOG_INFO_ENABLED        1
#define LOG_WARNING_ENABLED     1
#define LOG_ERROR_ENABLED       1
#include "SysCall.h"

#include "us-MicroAES.h"

/*
 * Byte copy. GCC emits memcpy for aggregate copies. The toolchain memcpy
 * is not built for this PIE image.
 */
#pragma GCC optimize ("no-tree-loop-distribute-patterns")
void* memcpy(void* destination, const void* source, size_t length)
{
    uint8_t* dst = (uint8_t*)destination;
    const uint8_t* src = (const uint8_t*)source;

    while (length--)
    {
        *dst++ = *src++;
    }

    return destination;
}

static void us_memset(void* destination, uint8_t value, size_t length)
{
    uint8_t* dst = (uint8_t*)destination;

    while (length--)
    {
        *dst++ = value;
    }
}

static int us_memcmp(const void* left, const void* right, size_t length)
{
    const uint8_t* l = (const uint8_t*)left;
    const uint8_t* r = (const uint8_t*)right;

    while (length--)
    {
        if (*l != *r)
        {
            return (int)*l - (int)*r;
        }

        ++l;
        ++r;
    }

    return 0;
}

int main(void)
{
    SysStatus retVal;
    bool testPass = true;

    LOG_PRINTF(" > Container : Microservice Test User App");

    SYS_INITIALISE_IPC_MESSAGEBOX(retVal, 4);

    retVal = us_MicroAES_Initialise();
    if (retVal != SysStatus_Success)
    {
        if (retVal == SysStatus_NotFound)
        {
            LOG_PRINTF(" > us_MicroAES does not exists.");
        }
        else
        {
            LOG_PRINTF(" > us_MicroAES_Initialise failed with error %d. Exiting the User Application...", retVal);
        }
        Sys_Exit();
    }

    /* Test Cases */
    {
        static const uint8_t key[US_MICROAES_KEY_SIZE] =
        {
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
            0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
        };

        static const uint8_t iv[US_MICROAES_BLOCK_SIZE] =
        {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
        };

        /* Two AES blocks of plaintext */
        static const uint8_t plain[32] =
        {
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
            0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
            0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
            0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51
        };

        uint8_t cipher[32];
        uint8_t decrypted[32];
        uint8_t r;
        int i;

        /* Acquire session */
        r = us_MicroAES_AcquireSession(key);
        if (r != usStatus_Success)
        {
            LOG_PRINTF(" > AcquireSession : FAIL (%d)", r);
            testPass = false;
        }
        else
        {
            LOG_PRINTF(" > AcquireSession : SUCCESS");
        }

        /* ---- ECB round-trip ---- */
        us_memset(cipher, 0, sizeof(cipher));
        us_memset(decrypted, 0, sizeof(decrypted));
        r = us_MicroAES_ECB_encrypt(plain, 32, cipher);
        r |= us_MicroAES_ECB_decrypt(cipher, 32, decrypted);
        if (r == usStatus_Success && us_memcmp(plain, decrypted, 32) == 0)
        {
            LOG_PRINTF(" > ECB round-trip : SUCCESS");
        }
        else
        {
            LOG_PRINTF(" > ECB round-trip : FAIL");
            testPass = false;
        }

        /* ---- CBC round-trip ---- */
        us_memset(cipher, 0, sizeof(cipher));
        us_memset(decrypted, 0, sizeof(decrypted));
        r = us_MicroAES_CBC_encrypt(iv, plain, 32, cipher);
        r |= us_MicroAES_CBC_decrypt(iv, cipher, 32, decrypted);
        if (r == usStatus_Success && us_memcmp(plain, decrypted, 32) == 0)
        {
            LOG_PRINTF(" > CBC round-trip : SUCCESS");
        }
        else
        {
            LOG_PRINTF(" > CBC round-trip : FAIL");
            testPass = false;
        }

        /* ---- CFB round-trip ---- */
        us_memset(cipher, 0, sizeof(cipher));
        us_memset(decrypted, 0, sizeof(decrypted));
        r = us_MicroAES_CFB_encrypt(iv, plain, 32, cipher);
        r |= us_MicroAES_CFB_decrypt(iv, cipher, 32, decrypted);
        if (r == usStatus_Success && us_memcmp(plain, decrypted, 32) == 0)
        {
            LOG_PRINTF(" > CFB round-trip : SUCCESS");
        }
        else
        {
            LOG_PRINTF(" > CFB round-trip : FAIL");
            testPass = false;
        }

        /* ---- OFB round-trip ---- */
        us_memset(cipher, 0, sizeof(cipher));
        us_memset(decrypted, 0, sizeof(decrypted));
        r = us_MicroAES_OFB_encrypt(iv, plain, 32, cipher);
        r |= us_MicroAES_OFB_decrypt(iv, cipher, 32, decrypted);
        if (r == usStatus_Success && us_memcmp(plain, decrypted, 32) == 0)
        {
            LOG_PRINTF(" > OFB round-trip : SUCCESS");
        }
        else
        {
            LOG_PRINTF(" > OFB round-trip : FAIL");
            testPass = false;
        }

        /* ---- CTR round-trip ---- */
        us_memset(cipher, 0, sizeof(cipher));
        us_memset(decrypted, 0, sizeof(decrypted));
        r = us_MicroAES_CTR_encrypt(iv, plain, 32, cipher);
        r |= us_MicroAES_CTR_decrypt(iv, cipher, 32, decrypted);
        if (r == usStatus_Success && us_memcmp(plain, decrypted, 32) == 0)
        {
            LOG_PRINTF(" > CTR round-trip : SUCCESS");
        }
        else
        {
            LOG_PRINTF(" > CTR round-trip : FAIL");
            testPass = false;
        }

        (void)i;

        /* Release session */
        r = us_MicroAES_ReleaseSession();
        if (r != usStatus_Success)
        {
            LOG_PRINTF(" > ReleaseSession : FAIL (%d)", r);
            testPass = false;
        }
        else
        {
            LOG_PRINTF(" > ReleaseSession : SUCCESS");
        }
    }

    LOG_PRINTF(" > usTest : %s", testPass ? "SUCCESS" : "FAIL");
    /* Exit the Container */
    Sys_Exit();

    return 0;
}