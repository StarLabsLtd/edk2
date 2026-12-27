#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
set -eu
cd "$(dirname "$0")/../.."
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT HUP INT TERM
for arch in X64 Ia32; do
  flags=
  if [ "$arch" = Ia32 ]; then
    flags='-m32 -malign-double -DEFI32 -fno-pie -no-pie'
  fi
  for source in UefiPayloadPkg/UefiPayloadEntry/AcpiTableTest.c \
    MdeModulePkg/Universal/Variable/RuntimeDxe/ExitBootServicesTest.c \
    MdeModulePkg/Universal/SecurityStubDxe/SecurityStubTest.c \
    SecurityPkg/Tcg/Tcg2Dxe/Tcg2EventLogTest.c \
    UefiPayloadPkg/Tpm2AcpiTableDxe/Tpm2AcpiTableTest.c; do
    echo "Host test: $arch $source"
    set -- "$source"
    case "$source" in
      */ExitBootServicesTest.c)
        set -- "$@" -DMDEPKG_NDEBUG -DVARIABLE_EXIT_BOOT_SERVICES_CBMEM \
          -D_PCD_GET_MODE_BOOL_PcdCbmemTimestamps=0 -DNO_MSABI_VA_FUNCS \
          -D_PCD_GET_MODE_32_PcdMaximumAsciiStringLength=0 -D_PCD_GET_MODE_32_PcdMaximumUnicodeStringLength=0 \
          UefiPayloadPkg/Library/CbMemLib/CbMemLib.c \
          MdePkg/Library/BasePrintLib/PrintLib.c MdePkg/Library/BasePrintLib/PrintLibInternal.c \
          MdePkg/Library/BaseLib/LShiftU64.c MdePkg/Library/BaseLib/DivU64x32Remainder.c \
          MdePkg/Library/BaseLib/Math64.c MdePkg/Library/BaseLib/Unaligned.c
        ;;
    esac
    "${CC:-cc}" $flags -std=gnu11 -fshort-wchar -fno-strict-aliasing -ffunction-sections -fdata-sections \
      -Wl,--gc-sections -Wall -Werror -O2 -IMdePkg/Include -I"MdePkg/Include/$arch" \
      -IMdeModulePkg/Include -ISecurityPkg/Include -IUefiPayloadPkg/Include \
      -IUefiCpuPkg/Include -ICryptoPkg/Include \
      "$@" -o "$test_dir/test"
    "$test_dir/test"
  done
done
