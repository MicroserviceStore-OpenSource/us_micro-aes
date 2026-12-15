@echo off
setlocal
REM Build Esp32_C6 PIE MicroAES + TestApp OTA packages (ProvisioningPackage_28 keys).
if not defined EMR_PYTHON set "EMR_PYTHON=C:\Users\mail\.espressif\python_env\idf5.5_py3.11_env\Scripts\python.exe"
set "PATH=C:\Users\mail\.espressif\tools\riscv32-esp-elf\esp-16.1.0_20260609\riscv32-esp-elf\bin;D:\dev\tools\msys32\usr\bin;%PATH%"
"%EMR_PYTHON%" "D:\dev\ZAYA\MSAIOSTeam\Tasks\esp32c6-pie-presleep\create_ms_ota_packages.py" --python "%EMR_PYTHON%" --rebuild aes
exit /b %ERRORLEVEL%
