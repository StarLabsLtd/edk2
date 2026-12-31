#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
set -eu
cd "$(dirname "$0")/../.."
arch=$1
window=${2:-}
case "$arch" in
  Ia32) set -- -m32 -malign-double -DEFI32 ;;
  X64)  set -- -m64 ;;
  *) exit 2 ;;
esac
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT HUP INT TERM
"${CC:-cc}" "$@" -std=gnu11 -fshort-wchar -fno-pie -no-pie \
  -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -Wall -Wextra -Werror -Wno-unused-parameter -Wno-missing-field-initializers \
  -IMdePkg/Include -I"MdePkg/Include/$arch" -IMdeModulePkg/Include \
  -IUefiPayloadPkg/Include -ISecurityPkg/Include \
  UefiPayloadPkg/CorebootMmCommunicationDxe/RuntimeAdmissionTest.c -o "$test_dir/runtime-admission"
"$test_dir/runtime-admission" ${window:+"$window"}
