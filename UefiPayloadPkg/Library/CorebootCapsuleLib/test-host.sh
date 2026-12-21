#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
set -eu
cd "$(dirname "$0")/../../.."
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT HUP INT TERM
"${CC:-cc}" -m32 -malign-double -std=gnu11 -fshort-wchar -DEFI32 \
  -fno-pie -no-pie -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -Wall -Wextra -Werror -IMdePkg/Include -IMdePkg/Include/Ia32 \
  -IUefiPayloadPkg/Include \
  UefiPayloadPkg/Library/CorebootCapsuleLib/ClientTest.c -o "$test_dir/client-test"
"$test_dir/client-test"
