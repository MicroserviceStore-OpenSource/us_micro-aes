# microAES Microservice 1.0

## Analyse

### License Check

micro-AES is Apache-2.0. Keep the notice with the sources.

### Required Resources

No Required Resource.

### Design Decisions

Implemented from the analysis. AES-128. The header's default modes stay available. The test covers ECB, CBC, CFB, OFB, and CTR. Memory copies stay inside the microservice.

## Test Environment

- Simulator: `make CONFIG=sim simulator`. Pass is `usTest : SUCCESS`.

| Core | Result |
|------|--------|
| Cortex-M0+ | pass |
| Cortex-M4 | pass |
| Cortex-M33 | pass |
| ESP32-C6 | pass |
