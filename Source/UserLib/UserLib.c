/*
 * @file
 *
 * @brief Microservice API static library source file. This source file/library
 *        runs in the caller execution.
 *
 ******************************************************************************/

/********************************* INCLUDES ***********************************/

#include "us-MicroAES.h"

#include "us_Internal.h"

#include "uService.h"

/***************************** MACRO DEFINITIONS ******************************/

#define US_MICROAES_TIMEOUT_MS      (5000u)

/***************************** TYPE DEFINITIONS *******************************/
typedef struct
{
    struct
    {
        uint32_t initialised        : 1;
    } flags;

    /*
    * The "Execution Index" is a system wide enumaration by the Microservice Runtime
    * to interact with the Microservice.
    */
    uint32_t execIndex;
} uS_UserLibSettings;

/**************************** FUNCTION PROTOTYPES *****************************/

/******************************** VARIABLES ***********************************/
PRIVATE uS_UserLibSettings userLibSettings;

PRIVATE const char usUID[SYS_EXEC_NAME_MAX_LENGTH] = "MICROAES";

/***************************** PRIVATE FUNCTIONS *******************************/

/***************************** PUBLIC FUNCTIONS *******************************/
#define INITIALISE_FUNCTIONEXPAND(a, b, c) a##b##c
#define INITIALISE_FUNCTION(name) INITIALISE_FUNCTIONEXPAND(us_, name, _Initialise)
SysStatus INITIALISE_FUNCTION(USERVICE_NAME_NONSTR)(void)
{
    /* Get the Microservice Index to interact with the Microservice */
    return uService_Initialise(usUID, &userLibSettings.execIndex);
}

uint8_t us_MicroAES_AcquireSession(const uint8_t* key)
{
    const uint32_t timeoutInMs = US_MICROAES_TIMEOUT_MS;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    {
        request.header.operation = usOp_AcquireSession;
        request.header.length = sizeof(usRequestPackage);
        us_memcpy(request.payload.acquire.key, key, US_MICROAES_KEY_SIZE);
    };

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success && response.header.status == usStatus_Success)
    {
        return (uint8_t)usStatus_Success;
    }

    if (retVal != SysStatus_Success)
    {
        return (uint8_t)usStatus_Timeout;
    }

    return (uint8_t)response.header.status;
}

uint8_t us_MicroAES_ReleaseSession(void)
{
    const uint32_t timeoutInMs = US_MICROAES_TIMEOUT_MS;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    {
        request.header.operation = usOp_ReleaseSession;
        request.header.length = sizeof(usRequestPackage);
    };

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success && response.header.status == usStatus_Success)
    {
        return (uint8_t)usStatus_Success;
    }

    if (retVal != SysStatus_Success)
    {
        return (uint8_t)usStatus_Timeout;
    }

    return (uint8_t)response.header.status;
}

uint8_t us_MicroAES_ECB_encrypt(const uint8_t* pntxt, const size_t dataLen, uint8_t* crtxt)
{
    const uint32_t timeoutInMs = US_MICROAES_TIMEOUT_MS;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    if (dataLen > US_MICROAES_MAX_DATA_SIZE)
    {
        return (uint8_t)usStatus_InvalidParam_SizeExceedAllowed;
    }

    {
        request.header.operation = usOp_ECB_encrypt;
        request.header.length = sizeof(usRequestPackage);
        request.payload.ecb.dataLen = dataLen;
        us_memcpy(request.payload.ecb.data, pntxt, dataLen);
    };

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success && response.header.status == usStatus_Success)
    {
        us_memcpy(crtxt, response.payload.ecb.data, response.payload.ecb.dataLen);
        return (uint8_t)usStatus_Success;
    }

    if (retVal != SysStatus_Success)
    {
        return (uint8_t)usStatus_Timeout;
    }

    return (uint8_t)response.header.status;
}

uint8_t us_MicroAES_ECB_decrypt(const uint8_t* crtxt, const size_t dataLen, uint8_t* pntxt)
{
    const uint32_t timeoutInMs = US_MICROAES_TIMEOUT_MS;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    if (dataLen > US_MICROAES_MAX_DATA_SIZE)
    {
        return (uint8_t)usStatus_InvalidParam_SizeExceedAllowed;
    }

    {
        request.header.operation = usOp_ECB_decrypt;
        request.header.length = sizeof(usRequestPackage);
        request.payload.ecb.dataLen = dataLen;
        us_memcpy(request.payload.ecb.data, crtxt, dataLen);
    };

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success && response.header.status == usStatus_Success)
    {
        us_memcpy(pntxt, response.payload.ecb.data, response.payload.ecb.dataLen);
        return (uint8_t)usStatus_Success;
    }

    if (retVal != SysStatus_Success)
    {
        return (uint8_t)usStatus_Timeout;
    }

    return (uint8_t)response.header.status;
}

uint8_t us_MicroAES_CBC_encrypt(const uint8_t* iv, const uint8_t* pntxt, const size_t dataLen, uint8_t* crtxt)
{
    const uint32_t timeoutInMs = US_MICROAES_TIMEOUT_MS;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    if (dataLen > US_MICROAES_MAX_DATA_SIZE)
    {
        return (uint8_t)usStatus_InvalidParam_SizeExceedAllowed;
    }

    {
        request.header.operation = usOp_CBC_encrypt;
        request.header.length = sizeof(usRequestPackage);
        us_memcpy(request.payload.cbc.iv, iv, US_MICROAES_BLOCK_SIZE);
        request.payload.cbc.dataLen = dataLen;
        us_memcpy(request.payload.cbc.data, pntxt, dataLen);
    };

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success && response.header.status == usStatus_Success)
    {
        us_memcpy(crtxt, response.payload.cbc.data, response.payload.cbc.dataLen);
        return (uint8_t)usStatus_Success;
    }

    if (retVal != SysStatus_Success)
    {
        return (uint8_t)usStatus_Timeout;
    }

    return (uint8_t)response.header.status;
}

uint8_t us_MicroAES_CBC_decrypt(const uint8_t* iv, const uint8_t* crtxt, const size_t dataLen, uint8_t* pntxt)
{
    const uint32_t timeoutInMs = US_MICROAES_TIMEOUT_MS;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    if (dataLen > US_MICROAES_MAX_DATA_SIZE)
    {
        return (uint8_t)usStatus_InvalidParam_SizeExceedAllowed;
    }

    {
        request.header.operation = usOp_CBC_decrypt;
        request.header.length = sizeof(usRequestPackage);
        us_memcpy(request.payload.cbc.iv, iv, US_MICROAES_BLOCK_SIZE);
        request.payload.cbc.dataLen = dataLen;
        us_memcpy(request.payload.cbc.data, crtxt, dataLen);
    };

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success && response.header.status == usStatus_Success)
    {
        us_memcpy(pntxt, response.payload.cbc.data, response.payload.cbc.dataLen);
        return (uint8_t)usStatus_Success;
    }

    if (retVal != SysStatus_Success)
    {
        return (uint8_t)usStatus_Timeout;
    }

    return (uint8_t)response.header.status;
}

uint8_t us_MicroAES_CFB_encrypt(const uint8_t* iv, const uint8_t* pntxt, const size_t dataLen, uint8_t* crtxt)
{
    const uint32_t timeoutInMs = US_MICROAES_TIMEOUT_MS;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    if (dataLen > US_MICROAES_MAX_DATA_SIZE)
    {
        return (uint8_t)usStatus_InvalidParam_SizeExceedAllowed;
    }

    {
        request.header.operation = usOp_CFB_encrypt;
        request.header.length = sizeof(usRequestPackage);
        us_memcpy(request.payload.cfb.iv, iv, US_MICROAES_BLOCK_SIZE);
        request.payload.cfb.dataLen = dataLen;
        us_memcpy(request.payload.cfb.data, pntxt, dataLen);
    };

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success && response.header.status == usStatus_Success)
    {
        us_memcpy(crtxt, response.payload.cfb.data, response.payload.cfb.dataLen);
        return (uint8_t)usStatus_Success;
    }

    if (retVal != SysStatus_Success)
    {
        return (uint8_t)usStatus_Timeout;
    }

    return (uint8_t)response.header.status;
}

uint8_t us_MicroAES_CFB_decrypt(const uint8_t* iv, const uint8_t* crtxt, const size_t dataLen, uint8_t* pntxt)
{
    const uint32_t timeoutInMs = US_MICROAES_TIMEOUT_MS;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    if (dataLen > US_MICROAES_MAX_DATA_SIZE)
    {
        return (uint8_t)usStatus_InvalidParam_SizeExceedAllowed;
    }

    {
        request.header.operation = usOp_CFB_decrypt;
        request.header.length = sizeof(usRequestPackage);
        us_memcpy(request.payload.cfb.iv, iv, US_MICROAES_BLOCK_SIZE);
        request.payload.cfb.dataLen = dataLen;
        us_memcpy(request.payload.cfb.data, crtxt, dataLen);
    };

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success && response.header.status == usStatus_Success)
    {
        us_memcpy(pntxt, response.payload.cfb.data, response.payload.cfb.dataLen);
        return (uint8_t)usStatus_Success;
    }

    if (retVal != SysStatus_Success)
    {
        return (uint8_t)usStatus_Timeout;
    }

    return (uint8_t)response.header.status;
}

uint8_t us_MicroAES_OFB_encrypt(const uint8_t* iv, const uint8_t* pntxt, const size_t dataLen, uint8_t* crtxt)
{
    const uint32_t timeoutInMs = US_MICROAES_TIMEOUT_MS;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    if (dataLen > US_MICROAES_MAX_DATA_SIZE)
    {
        return (uint8_t)usStatus_InvalidParam_SizeExceedAllowed;
    }

    {
        request.header.operation = usOp_OFB_encrypt;
        request.header.length = sizeof(usRequestPackage);
        us_memcpy(request.payload.ofb.iv, iv, US_MICROAES_BLOCK_SIZE);
        request.payload.ofb.dataLen = dataLen;
        us_memcpy(request.payload.ofb.data, pntxt, dataLen);
    };

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success && response.header.status == usStatus_Success)
    {
        us_memcpy(crtxt, response.payload.ofb.data, response.payload.ofb.dataLen);
        return (uint8_t)usStatus_Success;
    }

    if (retVal != SysStatus_Success)
    {
        return (uint8_t)usStatus_Timeout;
    }

    return (uint8_t)response.header.status;
}

uint8_t us_MicroAES_OFB_decrypt(const uint8_t* iv, const uint8_t* crtxt, const size_t dataLen, uint8_t* pntxt)
{
    const uint32_t timeoutInMs = US_MICROAES_TIMEOUT_MS;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    if (dataLen > US_MICROAES_MAX_DATA_SIZE)
    {
        return (uint8_t)usStatus_InvalidParam_SizeExceedAllowed;
    }

    {
        request.header.operation = usOp_OFB_decrypt;
        request.header.length = sizeof(usRequestPackage);
        us_memcpy(request.payload.ofb.iv, iv, US_MICROAES_BLOCK_SIZE);
        request.payload.ofb.dataLen = dataLen;
        us_memcpy(request.payload.ofb.data, crtxt, dataLen);
    };

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success && response.header.status == usStatus_Success)
    {
        us_memcpy(pntxt, response.payload.ofb.data, response.payload.ofb.dataLen);
        return (uint8_t)usStatus_Success;
    }

    if (retVal != SysStatus_Success)
    {
        return (uint8_t)usStatus_Timeout;
    }

    return (uint8_t)response.header.status;
}

uint8_t us_MicroAES_CTR_encrypt(const uint8_t* iv, const uint8_t* pntxt, const size_t dataLen, uint8_t* crtxt)
{
    const uint32_t timeoutInMs = US_MICROAES_TIMEOUT_MS;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    if (dataLen > US_MICROAES_MAX_DATA_SIZE)
    {
        return (uint8_t)usStatus_InvalidParam_SizeExceedAllowed;
    }

    {
        request.header.operation = usOp_CTR_encrypt;
        request.header.length = sizeof(usRequestPackage);
        us_memcpy(request.payload.ctr.iv, iv, US_MICROAES_BLOCK_SIZE);
        request.payload.ctr.dataLen = dataLen;
        us_memcpy(request.payload.ctr.data, pntxt, dataLen);
    };

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success && response.header.status == usStatus_Success)
    {
        us_memcpy(crtxt, response.payload.ctr.data, response.payload.ctr.dataLen);
        return (uint8_t)usStatus_Success;
    }

    if (retVal != SysStatus_Success)
    {
        return (uint8_t)usStatus_Timeout;
    }

    return (uint8_t)response.header.status;
}

uint8_t us_MicroAES_CTR_decrypt(const uint8_t* iv, const uint8_t* crtxt, const size_t dataLen, uint8_t* pntxt)
{
    const uint32_t timeoutInMs = US_MICROAES_TIMEOUT_MS;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    if (dataLen > US_MICROAES_MAX_DATA_SIZE)
    {
        return (uint8_t)usStatus_InvalidParam_SizeExceedAllowed;
    }

    {
        request.header.operation = usOp_CTR_decrypt;
        request.header.length = sizeof(usRequestPackage);
        us_memcpy(request.payload.ctr.iv, iv, US_MICROAES_BLOCK_SIZE);
        request.payload.ctr.dataLen = dataLen;
        us_memcpy(request.payload.ctr.data, crtxt, dataLen);
    };

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success && response.header.status == usStatus_Success)
    {
        us_memcpy(pntxt, response.payload.ctr.data, response.payload.ctr.dataLen);
        return (uint8_t)usStatus_Success;
    }

    if (retVal != SysStatus_Success)
    {
        return (uint8_t)usStatus_Timeout;
    }

    return (uint8_t)response.header.status;
}