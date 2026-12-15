# us-MicroAES Microservice

An embedded Microservice that exposes the **AES** block cipher (multiple modes of
operation) as a run-time isolated, access-controlled service for
Microcontrollers (Arm Cortex-M / RISC-V) and the x86 simulator.

## Overview

This Microservice wraps the open-source **micro-AES** library.

> ### Credits & License (IMPORTANT)
> - **Library:** micro-AES
> - **Author / Owner:** polfosol
> - **Repository:** https://github.com/polfosol/micro-AES
> - **Commit pinned:** `df2a44f`
> - **License:** The Unlicense (public domain).
>
> All credit for the AES implementation goes to **polfosol** and the
> contributors of the micro-AES project. This Microservice only provides a
> thin, IPC-based wrapper around that library and claims no ownership over the
> cryptographic implementation.

The Microservice is configured for **AES-256** (32-byte keys) and exposes the
following classic (non-authenticated) block cipher modes:

| Mode | Encrypt | Decrypt |
|------|---------|---------|
| ECB  | ✅      | ✅      |
| CBC  | ✅      | ✅      |
| CFB  | ✅      | ✅      |
| OFB  | ✅      | ✅      |
| CTR  | ✅      | ✅      |

### Enabled / Disabled Features

**Enabled**
- AES key length: **256-bit only** (configured via `AES___ = 256`).
- Modes: **ECB, CBC, CFB, OFB, CTR** (encryption + decryption).
- CBC ciphertext stealing (`CTS`) is left at the library default so that non
  block-aligned CBC lengths are supported.

**Disabled** (to keep the payload small and the binary lean)
- All authenticated / advanced modes: GCM, CCM, EAX, SIV, GCM-SIV, OCB, XTS,
  KW/KWA, FPE, and the Poly1305 helper.
- AES-128 and AES-192 (only AES-256 is compiled in).

## Build & Run

### Steps
1. Clone and Initialise the Repo using 
    > make init_repo

    It will clone the open-source library (see the version in the `Libs/libraries.txt`)

2. Apply `Libs/0001-Microservice-Changes.patch`

    - Enables AES256
    - Uses mock standard functions (us_memcpy, us_memset ..., see Source/us_std.c)
    - Removes Unaligned Accesses (Microservices do not allow unaligned accesses)

3. Copy the required `CPU Core SDK` from Microservice Store's Developer Dashboards to `Environment/CPU/`.

4. Generate the Microservice Store Package to submit
    > make package CONFIG=<CONFIG_NAME>
  
      (Find configs under `Configurations` directory)

## Running Test Simulator
You dont need and embedded target to run the tests. There is a simulator config where you can run the Microservice and a Test Application in the development environment (Linux).

Then run the simulator
 > make simulator CONFIG=sim

You should see the test results

```
$ make simulator CONFIG=sim

Running simulator (timeout 1s)...

========================================

    0 > MicroAES Microservice. Version : 1.0
    1 > Container : Microservice Test User App
    1 > AcquireSession : SUCCESS
    1 > ECB round-trip : SUCCESS
    1 > CBC round-trip : SUCCESS
    1 > CFB round-trip : SUCCESS
    1 > OFB round-trip : SUCCESS
    1 > CTR round-trip : SUCCESS
    1 > ReleaseSession : SUCCESS
    1 > usTest : SUCCESS

========================================
Simulator run complete.

```
