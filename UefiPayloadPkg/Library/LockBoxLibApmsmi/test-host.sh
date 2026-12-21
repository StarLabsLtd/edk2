#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
set -eu
cd "$(dirname "$0")/../../.."
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT HUP INT TERM
"${CC:-cc}" -std=gnu11 -fshort-wchar -ffunction-sections -fdata-sections \
  -Wl,--gc-sections -Wall -Werror -D_PCD_GET_MODE_32_PcdMaximumDevicePathNodeCount=1000 \
  -IMdePkg/Include -IMdePkg/Include/X64 -IMdeModulePkg/Include -ISecurityPkg/Include \
  UefiPayloadPkg/Library/LockBoxLibApmsmi/HandoffTest.c \
  MdePkg/Library/UefiDevicePathLib/DevicePathUtilities.c \
  MdePkg/Library/UefiDevicePathLib/UefiDevicePathLib.c -o "$test_dir/handoff-test"
"$test_dir/handoff-test"
