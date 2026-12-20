/** @file
  Answer the FMP driver's flash calls when ASS programs the flash.

  Copyright (c) 2026, Star Labs Systems. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include <Uefi.h>
#include <Library/CorebootCapsuleLib.h>
#include <Library/SmmStoreLib.h>

/**
  Check that ASS can program the flash.
**/
EFI_STATUS
SmmStoreLibInitialize (
  VOID
  )
{
  UINT32  Flash, Block;

  return CorebootCapsuleGeometry (&Flash, &Block);
}

/**
  Get the block size that ASS programs.
**/
EFI_STATUS
SmmStoreLibGetBlockSize (
  OUT UINTN  *BlockSize
  )
{
  UINT32      Flash, Block;
  EFI_STATUS  Status;

  if (BlockSize == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  Status = CorebootCapsuleGeometry (&Flash, &Block);
  if (!EFI_ERROR (Status)) {
    *BlockSize = Block;
  }

  return Status;
}

/**
  Get the number of blocks in the flash.
**/
EFI_STATUS
SmmStoreLibGetNumBlocks (
  OUT UINTN  *NumBlocks
  )
{
  UINT32      Flash, Block;
  EFI_STATUS  Status;

  if (NumBlocks == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  Status = CorebootCapsuleGeometry (&Flash, &Block);
  if (!EFI_ERROR (Status)) {
    *NumBlocks = Flash / Block;
  }

  return Status;
}

/**
  Not supported: updates go through CorebootCapsuleApply().
**/
EFI_STATUS
SmmStoreLibReadAnyBlock (
  IN EFI_LBA    Block,
  IN UINTN      Offset,
  IN OUT UINTN  *Size,
  OUT UINT8     *Buffer
  )
{
  return EFI_UNSUPPORTED;
}

/**
  Not supported: updates go through CorebootCapsuleApply().
**/
EFI_STATUS
SmmStoreLibEraseAnyBlock (
  IN EFI_LBA  Block
  )
{
  return EFI_UNSUPPORTED;
}

/**
  Not supported: updates go through CorebootCapsuleApply().
**/
EFI_STATUS
SmmStoreLibWriteAnyBlock (
  IN EFI_LBA    Block,
  IN UINTN      Offset,
  IN OUT UINTN  *Size,
  IN UINT8      *Buffer
  )
{
  return EFI_UNSUPPORTED;
}

/**
  End the open transaction, if there is one.
**/
VOID
EFIAPI
SmmStoreLibDeinitialize (
  VOID
  )
{
  CorebootCapsuleClose ();
}

/**
  Not supported: variables go through the ASS mailbox.
**/
EFI_STATUS
EFIAPI
SmmStoreLibVariableBegin (
  OUT UINT64  *Generation
  )
{
  return EFI_UNSUPPORTED;
}

/**
  Not supported: variables go through the ASS mailbox.
**/
EFI_STATUS
EFIAPI
SmmStoreLibVariableEnd (
  VOID
  )
{
  return EFI_UNSUPPORTED;
}

/**
  Not supported: variables go through the ASS mailbox.
**/
EFI_STATUS
SmmStoreLibGetMmioAddress (
  OUT EFI_PHYSICAL_ADDRESS  *Address
  )
{
  return EFI_UNSUPPORTED;
}

/**
  Not supported: variables go through the ASS mailbox.
**/
EFI_STATUS
SmmStoreLibRead (
  IN EFI_LBA    Block,
  IN UINTN      Offset,
  IN OUT UINTN  *Size,
  OUT UINT8     *Buffer
  )
{
  return EFI_UNSUPPORTED;
}

/**
  Not supported: variables go through the ASS mailbox.
**/
EFI_STATUS
SmmStoreLibWrite (
  IN EFI_LBA    Block,
  IN UINTN      Offset,
  IN OUT UINTN  *Size,
  IN UINT8      *Buffer
  )
{
  return EFI_UNSUPPORTED;
}

/**
  Not supported: variables go through the ASS mailbox.
**/
EFI_STATUS
SmmStoreLibEraseBlock (
  IN EFI_LBA  Block
  )
{
  return EFI_UNSUPPORTED;
}

/**
  Nothing here is used at runtime.
**/
VOID
EFIAPI
SmmStoreLibVirtualAddressChange (
  IN CONVERT_POINTER_CALLBACK  Callback
  )
{
}
