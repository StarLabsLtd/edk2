/** @file
  Serve variables at runtime from memory and record changes in flash without SMM.

  Copyright (c) 2026, Star Labs Systems. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <PiDxe.h>
#include <Protocol/CorebootAssMailbox.h>

/**
  Prepare for the runtime store. Without it, runtime requests go to SMM.

  @param[in] SpiBar      Registers of the SPI controller.
  @param[in] Window      Flash address of the window for changes.
  @param[in] WindowSize  Size of the window.
  @param[in] Capacity    Bytes that the variables and locks can take.
**/
EFI_STATUS
RuntimeStoreInit (
  IN UINTN   SpiBar,
  IN UINT32  Window,
  IN UINT32  WindowSize,
  IN UINTN   Capacity
  );

/// Remember a lock that ASS accepted.
VOID
RuntimeStoreAddLock (
  IN CONST EFI_GUID  *Guid,
  IN CONST VOID      *Name,
  IN UINT16          NameSize
  );

/// Set up the checks of the variables that the UEFI specification defines.
VOID
RuntimeStoreEndOfDxe (
  VOID
  );

/// Map the SPI controller for the operating system.
VOID
RuntimeStoreReadyToBoot (
  VOID
  );

/// Drop all variables, so that they can be added again.
VOID
RuntimeStoreClear (
  VOID
  );

/**
  Add a variable. Only the name and attributes of a boot-only one are kept.

  @retval EFI_SUCCESS           The variable was added.
  @retval EFI_OUT_OF_RESOURCES  There is no room.
**/
EFI_STATUS
RuntimeStoreAdd (
  IN CONST COREBOOT_ASS_VARIABLE  *Variable
  );

/// Remember the key of the memory overwrite lock.
VOID
RuntimeStoreSetMorKey (
  IN CONST EFI_GUID  *Guid,
  IN CONST CHAR16    *Name,
  IN CONST VOID      *Data,
  IN UINTN           DataSize
  );

/// Check that the window can be read and is empty.
BOOLEAN
RuntimeStoreUsable (
  VOID
  );

EFI_STATUS
RuntimeStoreGet (
  IN     CONST EFI_GUID  *Guid,
  IN     CONST CHAR16    *Name,
  IN     UINTN           NameSize,
  OUT    UINT32          *Attributes,
  IN OUT UINTN           *DataSize,
  OUT    VOID            *Data
  );

EFI_STATUS
RuntimeStoreGetNext (
  IN OUT EFI_GUID  *Guid,
  IN OUT CHAR16    *Name,
  IN OUT UINTN     *NameSize
  );

EFI_STATUS
RuntimeStoreSet (
  IN CONST EFI_GUID  *Guid,
  IN CONST CHAR16    *Name,
  IN UINTN           NameSize,
  IN UINT32          Attributes,
  IN CONST VOID      *Data,
  IN UINTN           DataSize
  );

EFI_STATUS
RuntimeStoreQuery (
  IN  UINT32  Attributes,
  OUT UINT64  *MaximumStorage,
  OUT UINT64  *RemainingStorage,
  OUT UINT64  *MaximumVariable
  );

VOID
RuntimeStoreConvertPointers (
  VOID
  );
