# DMR
Download more RAM to your PS Vita.

This kernel plugin allows game applications on PS Vita to grow their `MAIN` memory budget via `sceAppMgrGrowMemory` / `sceAppMgrGrowMemory3` (up to 381 MiB total `MAIN` budget).

## Supported Firmware (>= 3.60, plus 3.55/3.57)
Module and imported library versions are distinguished strictly by their **NIDs** (never by a spoofable system software version), and pre-patch instruction bytes are verified before any hook or patch is applied:

- **Retail (CEX), DevKit (TOOL), TestKit (DEX), Internal QAF**: `3.55`, `3.57`, `3.60`, `3.61`, `3.63`, `3.65`, `3.650.000`, `3.67`, `3.68`, `3.69`, `3.70`, `3.71`, `3.72`, `3.73`, `3.74`, `4.00` INAI (`os0_active`)
- **Debug (`FW_DEBUG=1`)**: `4.00` INAI (`os0_inactive` debug bank, `SceAppMgr` NID `0x51C8AC87`)

## Usage
1. Copy `DMR.skprx` to `ur0:tai/DMR.skprx` and list it under `*KERNEL` in `ur0:tai/config.txt`.
2. Reboot and call `int sceAppMgrGrowMemory(SceSize size, int killMiniApps)` from your application.

## Building & Verification
```bash
# Host unit tests
cc -I DMR -Wall -Wextra -Werror tests/test_dmr_profiles.c -o /tmp/test_dmr && /tmp/test_dmr

# Offline verification against decrypted firmware SceAppMgr binaries
python3 tools/check_firmware_compat.py /path/to/decrypted/firmwares

# Build DMR.skprx with VitaSDK (Docker)
docker run --rm -v "$(pwd)":/project -w /project vitasdk/vitasdk:latest sh -c '
  mkdir -p build && cd build
  cmake -DCMAKE_TOOLCHAIN_FILE=$VITASDK/share/vita.toolchain.cmake ..
  make
'
```
