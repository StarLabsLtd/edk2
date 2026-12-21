/** @file
  Without ASS, leave updates to the FMP driver's own flash path.

  Copyright (c) 2026, Star Labs Systems. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include <Library/CorebootCapsuleLib.h>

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
  )
{
  return EFI_UNSUPPORTED;
}

/**
  Tell whether ASS programs the flash.

  @retval TRUE   Updates go through CorebootCapsuleApply().
  @retval FALSE  Updates use the FMP driver's own flash path.
**/
BOOLEAN
EFIAPI
CorebootCapsuleIsProtected (
  VOID
  )
{
  return FALSE;
}
