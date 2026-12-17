#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
set -eu
cd "$(dirname "$0")/../.."
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT HUP INT TERM
"${CC:-cc}" ${CFLAGS:-} -m32 -malign-double -std=gnu11 -fshort-wchar -fno-pie -no-pie \
  -ffunction-sections -fdata-sections -Wl,--gc-sections -Wall -Werror \
  -I. -IMdePkg/Include -IMdePkg/Include/Ia32 -IMdeModulePkg/Include \
  -IUefiPayloadPkg/Include -ISecurityPkg/Include -IStandaloneMmPkg/Include \
  MdeModulePkg/Universal/Variable/RuntimeDxe/RuntimeCacheTest.c \
  MdePkg/Library/BaseDebugLibNull/DebugLib.c -o "$test_dir/mm-cache"
"$test_dir/mm-cache"
