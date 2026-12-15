#define LOG_ERROR_ENABLED   1
#define LOG_WARNING_ENABLED 1
#define LOG_INFO_ENABLED    1
#include "uService.h"

#include "us-MicroAES.h"

#include "us_Internal.h"

#ifndef CFG_US_MAX_NUM_OF_SESSION
#define CFG_US_MAX_NUM_OF_SESSION   1       /* Let us allow one session at a time */
#endif

#define US_INVALID_SENDER_ID    (0xFFu)

typedef struct
{
    bool     sessionActive;
    uint8_t  ownerID;
    uint8_t  key[US_MICROAES_KEY_SIZE];
} usSessionContext;

PRIVATE void startService(void);
PRIVATE void processRequest(uint8_t senderID, usRequestPackage* request);
PRIVATE void sendError(uint8_t receiverID, uint16_t operation, uint8_t status);

PRIVATE usSessionContext usSession;

int main()
{
    SysStatus retVal;

    uService_PrintIntro();

    SYS_INITIALISE_IPC_MESSAGEBOX(retVal, CFG_US_MAX_NUM_OF_SESSION);
    if (retVal != SysStatus_Success)
    {
        LOG_ERROR("Failed to initialise MessageBox. Error : %d", retVal);
    }
    else
    {
        startService();
    }

    LOG_ERROR("Exiting the Microservice...");
    Sys_Exit();
}

PRIVATE void startService(void)
{
    usRequestPackage request;

    uint32_t sequenceNo; (void)sequenceNo;
    usStatus responseStatus;
    uint8_t senderID = 0xFF;

    usSession.sessionActive = false;
    usSession.ownerID = US_INVALID_SENDER_ID;

    while (true)
    {
        bool dataReceived = false;
        uint32_t receivedLen = 0;
        responseStatus = usStatus_Success;

        (void)Sys_IsMessageReceived(&dataReceived, &receivedLen, &sequenceNo);
        if (!dataReceived || receivedLen == 0)
        {
            /* Sleep until receive an IPC message */
            Sys_WaitForEvent(SysEvent_IPCMessage, 0);

            continue;
        }

        if (receivedLen <= USERVICE_PACKAGE_HEADER_SIZE)
        {
            responseStatus = usStatus_InvalidParam_UnsufficientSize;
            LOG_PRINTF(" > Unsufficint Mandatory Received Length (%d)/(%d)",
                receivedLen, USERVICE_PACKAGE_HEADER_SIZE);
        }

        /* Get the message */
        (void)Sys_ReceiveMessage(&senderID, (uint8_t*)&request, receivedLen, &sequenceNo);

        /* Do not process the message if there was an error */
        if (responseStatus != usStatus_Success)
        {
            sendError(senderID, request.header.operation, responseStatus);
            continue;
        }

        /* Process the request */
        processRequest(senderID, &request);
    }
}

PRIVATE void processRequest(uint8_t senderID, usRequestPackage* request)
{
    SysStatus retVal = SysStatus_Success;
    usResponsePackage response;
    uint32_t sequenceNo;

    (void)retVal;

    response.header = request->header;

    /*
     * Session ownership check for all operations except AcquireSession.
     * Only the caller that owns the active session may issue crypto/release
     * operations.
     */
    if (request->header.operation != usOp_AcquireSession)
    {
        if ((!usSession.sessionActive) || (usSession.ownerID != senderID))
        {
            LOG_ERROR("Session ownership check failed for sender %d", senderID);
            sendError(senderID, request->header.operation, usStatus_InvalidSession);
            return;
        }
    }

    switch (request->header.operation)
    {
        case usOp_AcquireSession:
        {
            if (usSession.sessionActive)
            {
                LOG_ERROR("Session already acquired by sender %d", usSession.ownerID);
                sendError(senderID, request->header.operation, usStatus_NoSessionSlotAvailable);
                return;
            }

            us_memcpy(usSession.key, request->payload.acquire.key, US_MICROAES_KEY_SIZE);
            usSession.ownerID = senderID;
            usSession.sessionActive = true;

            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;
        }

        case usOp_ReleaseSession:
        {
            us_memset(usSession.key, 0, US_MICROAES_KEY_SIZE);
            usSession.ownerID = US_INVALID_SENDER_ID;
            usSession.sessionActive = false;

            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;
        }

        case usOp_ECB_encrypt:
        {
            if (request->payload.ecb.dataLen > US_MICROAES_MAX_DATA_SIZE)
            {
                LOG_ERROR("ECB encrypt data size exceed allowed");
                sendError(senderID, request->header.operation, usStatus_InvalidParam_SizeExceedAllowed);
                return;
            }

            AES_ECB_encrypt(usSession.key, request->payload.ecb.data,
                request->payload.ecb.dataLen, response.payload.ecb.data);

            response.payload.ecb.dataLen = request->payload.ecb.dataLen;
            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;
        }

        case usOp_ECB_decrypt:
        {
            if (request->payload.ecb.dataLen > US_MICROAES_MAX_DATA_SIZE)
            {
                LOG_ERROR("ECB decrypt data size exceed allowed");
                sendError(senderID, request->header.operation, usStatus_InvalidParam_SizeExceedAllowed);
                return;
            }

            AES_ECB_decrypt(usSession.key, request->payload.ecb.data,
                request->payload.ecb.dataLen, response.payload.ecb.data);

            response.payload.ecb.dataLen = request->payload.ecb.dataLen;
            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;
        }

        case usOp_CBC_encrypt:
        {
            char err;

            if (request->payload.cbc.dataLen > US_MICROAES_MAX_DATA_SIZE)
            {
                LOG_ERROR("CBC encrypt data size exceed allowed");
                sendError(senderID, request->header.operation, usStatus_InvalidParam_SizeExceedAllowed);
                return;
            }

            err = AES_CBC_encrypt(usSession.key, request->payload.cbc.iv,
                request->payload.cbc.data, request->payload.cbc.dataLen,
                response.payload.cbc.data);
            if (err != 0)
            {
                LOG_ERROR("AES_CBC_encrypt failed : %d", (int)err);
                sendError(senderID, request->header.operation, usStatus_InvalidParam_UnsufficientSize);
                return;
            }

            response.payload.cbc.dataLen = request->payload.cbc.dataLen;
            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;
        }

        case usOp_CBC_decrypt:
        {
            char err;

            if (request->payload.cbc.dataLen > US_MICROAES_MAX_DATA_SIZE)
            {
                LOG_ERROR("CBC decrypt data size exceed allowed");
                sendError(senderID, request->header.operation, usStatus_InvalidParam_SizeExceedAllowed);
                return;
            }

            err = AES_CBC_decrypt(usSession.key, request->payload.cbc.iv,
                request->payload.cbc.data, request->payload.cbc.dataLen,
                response.payload.cbc.data);
            if (err != 0)
            {
                LOG_ERROR("AES_CBC_decrypt failed : %d", (int)err);
                sendError(senderID, request->header.operation, usStatus_InvalidParam_UnsufficientSize);
                return;
            }

            response.payload.cbc.dataLen = request->payload.cbc.dataLen;
            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;
        }

        case usOp_CFB_encrypt:
        {
            if (request->payload.cfb.dataLen > US_MICROAES_MAX_DATA_SIZE)
            {
                LOG_ERROR("CFB encrypt data size exceed allowed");
                sendError(senderID, request->header.operation, usStatus_InvalidParam_SizeExceedAllowed);
                return;
            }

            AES_CFB_encrypt(usSession.key, request->payload.cfb.iv,
                request->payload.cfb.data, request->payload.cfb.dataLen,
                response.payload.cfb.data);

            response.payload.cfb.dataLen = request->payload.cfb.dataLen;
            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;
        }

        case usOp_CFB_decrypt:
        {
            if (request->payload.cfb.dataLen > US_MICROAES_MAX_DATA_SIZE)
            {
                LOG_ERROR("CFB decrypt data size exceed allowed");
                sendError(senderID, request->header.operation, usStatus_InvalidParam_SizeExceedAllowed);
                return;
            }

            AES_CFB_decrypt(usSession.key, request->payload.cfb.iv,
                request->payload.cfb.data, request->payload.cfb.dataLen,
                response.payload.cfb.data);

            response.payload.cfb.dataLen = request->payload.cfb.dataLen;
            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;
        }

        case usOp_OFB_encrypt:
        {
            if (request->payload.ofb.dataLen > US_MICROAES_MAX_DATA_SIZE)
            {
                LOG_ERROR("OFB encrypt data size exceed allowed");
                sendError(senderID, request->header.operation, usStatus_InvalidParam_SizeExceedAllowed);
                return;
            }

            AES_OFB_encrypt(usSession.key, request->payload.ofb.iv,
                request->payload.ofb.data, request->payload.ofb.dataLen,
                response.payload.ofb.data);

            response.payload.ofb.dataLen = request->payload.ofb.dataLen;
            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;
        }

        case usOp_OFB_decrypt:
        {
            if (request->payload.ofb.dataLen > US_MICROAES_MAX_DATA_SIZE)
            {
                LOG_ERROR("OFB decrypt data size exceed allowed");
                sendError(senderID, request->header.operation, usStatus_InvalidParam_SizeExceedAllowed);
                return;
            }

            AES_OFB_decrypt(usSession.key, request->payload.ofb.iv,
                request->payload.ofb.data, request->payload.ofb.dataLen,
                response.payload.ofb.data);

            response.payload.ofb.dataLen = request->payload.ofb.dataLen;
            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;
        }

        case usOp_CTR_encrypt:
        {
            if (request->payload.ctr.dataLen > US_MICROAES_MAX_DATA_SIZE)
            {
                LOG_ERROR("CTR encrypt data size exceed allowed");
                sendError(senderID, request->header.operation, usStatus_InvalidParam_SizeExceedAllowed);
                return;
            }

            AES_CTR_encrypt(usSession.key, request->payload.ctr.iv,
                request->payload.ctr.data, request->payload.ctr.dataLen,
                response.payload.ctr.data);

            response.payload.ctr.dataLen = request->payload.ctr.dataLen;
            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;
        }

        case usOp_CTR_decrypt:
        {
            if (request->payload.ctr.dataLen > US_MICROAES_MAX_DATA_SIZE)
            {
                LOG_ERROR("CTR decrypt data size exceed allowed");
                sendError(senderID, request->header.operation, usStatus_InvalidParam_SizeExceedAllowed);
                return;
            }

            AES_CTR_decrypt(usSession.key, request->payload.ctr.iv,
                request->payload.ctr.data, request->payload.ctr.dataLen,
                response.payload.ctr.data);

            response.payload.ctr.dataLen = request->payload.ctr.dataLen;
            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;
        }

        /* Unrecognised operation */
        default:
            sendError(senderID, response.header.operation, usStatus_InvalidOperation);
            break;
    }
}

PRIVATE void sendError(uint8_t receiverID, uint16_t operation, uint8_t status)
{
    uint32_t sequenceNo;
    (void)sequenceNo;
    usResponsePackage response =
    {
        .header.operation = operation,
        .header.status = status,
        .header.length = 0
    };

    (void)Sys_SendMessage(receiverID, (uint8_t*)&response, sizeof(response), &sequenceNo);
}