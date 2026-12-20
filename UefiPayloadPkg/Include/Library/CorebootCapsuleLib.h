/** @file
  Hand firmware updates to ASS, which checks their layout and programs the flash.

  Copyright (c) 2026, Star Labs Systems. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <Uefi.h>
#include <Protocol/FirmwareManagement.h>

/**
  Get the size of the flash and of the blocks that ASS programs.

  @param[out] FlashSize  The size of the flash in bytes.
  @param[out] BlockSize  The size of one block in bytes.

  @retval EFI_SUCCESS       Both sizes were returned.
  @retval EFI_DEVICE_ERROR  ASS returned sizes that cannot be used.
  @retval Others            ASS did not answer the request.
**/
EFI_STATUS
EFIAPI
CorebootCapsuleGeometry (
  OUT UINT32  *FlashSize,
  OUT UINT32  *BlockSize
  );

/**
  Copy an image below 4 GiB and have ASS check its flash layout.  The caller has
  verified the PKCS#7 signature.  Success opens the transaction that
  CorebootCapsuleApply() uses.

  @param[in] Image  The image, starting with its authentication header.
  @param[in] Size   The size of the image in bytes.

  @retval EFI_SUCCESS             ASS accepted the image.
  @retval EFI_INVALID_PARAMETER   Image is NULL or too small.
  @retval EFI_SECURITY_VIOLATION  The authentication header is not valid.
  @retval EFI_BAD_BUFFER_SIZE     The payload does not fit this flash.
  @retval Others                  ASS refused the image, or memory ran out.
**/
EFI_STATUS
EFIAPI
CorebootCapsuleAuthenticate (
  IN EFI_FIRMWARE_IMAGE_AUTHENTICATION  *Image,
  IN UINTN                              Size
  );

/**
  End the open transaction, if there is one, and free the copy of the image.
**/
VOID
EFIAPI
CorebootCapsuleClose (
  VOID
  );

/**
  Program every block of the image that ASS accepted, then end the transaction.

  @param[in] Progress  Optional function that reports the progress.

  @retval EFI_SUCCESS        The update is complete.
  @retval EFI_ACCESS_DENIED  No image has been accepted.
  @retval EFI_UNSUPPORTED    ASS does not program the flash in this build.
  @retval Others             ASS failed to program a block.
**/
EFI_STATUS
EFIAPI
CorebootCapsuleApply (
  IN EFI_FIRMWARE_MANAGEMENT_UPDATE_IMAGE_PROGRESS  Progress OPTIONAL
  );

/**
  Tell whether ASS programs the flash.

  @retval TRUE   Updates go through CorebootCapsuleApply().
  @retval FALSE  Updates use the FMP driver's own flash path.
**/
BOOLEAN
EFIAPI
CorebootCapsuleIsProtected (
  VOID
  );
