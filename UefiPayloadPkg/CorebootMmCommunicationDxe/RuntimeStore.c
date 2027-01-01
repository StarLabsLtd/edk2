/** @file
  Serve variables at runtime from memory and record changes in flash without SMM.

  The variable store is read-only once the operating system runs. A small window
  of the flash is not. Every change is added to that window, and coreboot checks
  it and applies it on the next boot. coreboot does not trust the window, so the
  checks here only tell the caller early what coreboot would refuse.

  The format of the window is in coreboot's
  src/drivers/efi_variable_service/ass_window.h.

  Copyright (c) 2026, Star Labs Systems. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "RuntimeStore.h"

#include <Guid/AuthenticatedVariableFormat.h>
#include <Guid/ImageAuthentication.h>
#include <Guid/MemoryOverwriteControl.h>
#include <Guid/VariableFormat.h>
#include <IndustryStandard/MemoryOverwriteRequestControlLock.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/DxeServicesTableLib.h>
#include <Library/IoLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiRuntimeLib.h>
#include <Library/VarCheckLib.h>

//
// Hardware sequencing registers of the Intel SPI controller.
//
#define R_SPI_HSFSTS_CTL       0x04
#define B_SPI_HSFSTS_FDONE     BIT0
#define B_SPI_HSFSTS_FCERR     BIT1
#define B_SPI_HSFSTS_SCIP      BIT5
#define B_SPI_HSFSTS_W1C       0x1FF
#define B_SPI_HSFSTS_FLOCKDN   BIT15
#define B_SPI_HSFSTS_FGO       BIT16
#define B_SPI_HSFSTS_FCYCLE    (0xF << 17)
#define V_SPI_HSFSTS_READ      (0 << 17)
#define V_SPI_HSFSTS_WRITE     (2 << 17)
#define N_SPI_HSFSTS_FDBC      24
#define B_SPI_HSFSTS_FDBC      (0x3F << N_SPI_HSFSTS_FDBC)
#define R_SPI_FADDR            0x08
#define R_SPI_FDATA            0x10
#define SPI_FIFO_SIZE          64
#define SPI_PAGE_SIZE          256

//
// A register read takes at least 100 ns, and programming a page takes a few
// milliseconds at most.
//
#define SPI_POLLS  1000000
#define SPI_TRIES  3

#define WINDOW_MAGIC       SIGNATURE_32 ('A', 'S', 'W', '2')
#define WINDOW_BLOCK_SIZE  SIZE_4KB

typedef struct {
  UINT32    Magic;
  UINT32    Tries;
} WINDOW_HEADER;

typedef struct {
  UINT32    Offset;
  UINT32    Size;
  UINT32    Crc;
  UINT32    HeaderCrc;
  UINT32    Commit;
} WINDOW_RECORD;

#define WINDOW_SLOTS  ((WINDOW_BLOCK_SIZE - sizeof (WINDOW_HEADER)) / sizeof (WINDOW_RECORD))

//
// coreboot stores a change with a longer header than it has in the window.
//
#define EXPANSION  (sizeof (AUTHENTICATED_VARIABLE_HEADER) - sizeof (COREBOOT_ASS_VARIABLE))

STATIC_ASSERT (sizeof (WINDOW_RECORD) == 20, "coreboot window format");
STATIC_ASSERT (EXPANSION == 32, "coreboot window format");

#define NV_BS_RT  (EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS)
#define MAX_DATA  SIZE_64KB

enum {
  MorUnlocked,
  MorLocked,
  MorLockedWithKey
};

STATIC UINTN    mSpiBar;
STATIC BOOLEAN  mSpiMapped;
STATIC UINT32   mWindow;
STATIC UINT32   mWindowSize;
STATIC UINT32   mWindowIndex;
STATIC UINT32   mWindowEnd;
STATIC BOOLEAN  mWindowReady;

//
// COREBOOT_ASS_POLICY records up to mLocksEnd, then COREBOOT_ASS_VARIABLE
// records up to mUsed. All of them are aligned to four bytes.
//
STATIC UINT8  *mBuffer;
STATIC UINTN  mBufferSize;
STATIC UINTN  mLocksEnd;
STATIC UINTN  mUsed;

STATIC UINT8  mMorKey[8];

STATIC VOID   ***mCheckPointers;
STATIC UINTN  mCheckPointerCount;

/**
  Wait until the SPI controller is idle.

  @param[out] Status  The last value of the status register.

  @retval TRUE   The controller is idle.
  @retval FALSE  It is busy, or is not the controller that coreboot locked.
**/
STATIC
BOOLEAN
SpiWait (
  OUT UINT32  *Status
  )
{
  UINTN  Poll;

  for (Poll = 0; Poll < SPI_POLLS; Poll++) {
    *Status = MmioRead32 (mSpiBar + R_SPI_HSFSTS_CTL);
    if ((*Status == MAX_UINT32) || ((*Status & B_SPI_HSFSTS_FLOCKDN) == 0)) {
      return FALSE;
    }

    if ((*Status & B_SPI_HSFSTS_SCIP) == 0) {
      return TRUE;
    }

    CpuPause ();
  }

  return FALSE;
}

/**
  Run one flash cycle.

  @param[in]      Cycle    V_SPI_HSFSTS_READ or V_SPI_HSFSTS_WRITE.
  @param[in]      Address  Flash address.
  @param[in, out] Data     Bytes to write, or the bytes read.
  @param[in]      Size     Number of bytes, at most SPI_FIFO_SIZE.

  @retval TRUE   The cycle ended. Only a read is known to have worked.
  @retval FALSE  The cycle failed.
**/
STATIC
BOOLEAN
SpiCycle (
  IN     UINT32  Cycle,
  IN     UINT32  Address,
  IN OUT UINT32  *Data,
  IN     UINT32  Size
  )
{
  UINT32  Status;
  UINT32  Index;

  if (!SpiWait (&Status)) {
    return FALSE;
  }

  MmioWrite32 (mSpiBar + R_SPI_FADDR, Address);
  if (Cycle == V_SPI_HSFSTS_WRITE) {
    for (Index = 0; Index < Size; Index += sizeof (UINT32)) {
      MmioWrite32 (mSpiBar + R_SPI_FDATA + Index, Data[Index / sizeof (UINT32)]);
    }
  }

  Status &= ~(UINT32)(B_SPI_HSFSTS_FCYCLE | B_SPI_HSFSTS_FDBC);
  Status |= B_SPI_HSFSTS_W1C | Cycle | ((Size - 1) << N_SPI_HSFSTS_FDBC) | B_SPI_HSFSTS_FGO;
  MmioWrite32 (mSpiBar + R_SPI_HSFSTS_CTL, Status);
  if (!SpiWait (&Status)) {
    return FALSE;
  }

  if (Cycle == V_SPI_HSFSTS_WRITE) {
    return TRUE;
  }

  //
  // An SMI that used the controller has cleared the result, and the data is not
  // ours.
  //
  if ((Status & (B_SPI_HSFSTS_FDONE | B_SPI_HSFSTS_FCERR)) != B_SPI_HSFSTS_FDONE) {
    return FALSE;
  }

  for (Index = 0; Index < Size; Index += sizeof (UINT32)) {
    Data[Index / sizeof (UINT32)] = MmioRead32 (mSpiBar + R_SPI_FDATA + Index);
  }

  return TRUE;
}

/**
  Write to the window and read it back.

  @param[in] Offset  Offset in the window.
  @param[in] Data    Bytes to write.
  @param[in] Size    Number of bytes.

  @retval TRUE   The flash holds the data.
  @retval FALSE  It does not.
**/
STATIC
BOOLEAN
WindowWrite (
  IN UINT32      Offset,
  IN CONST VOID  *Data,
  IN UINT32      Size
  )
{
  UINT32  Block[SPI_FIFO_SIZE / sizeof (UINT32)];
  UINT32  Address;
  UINT32  Chunk;
  UINTN   Try;

  while (Size != 0) {
    Address = mWindow + Offset;
    Chunk   = MIN (MIN (Size, SPI_FIFO_SIZE), SPI_PAGE_SIZE - Address % SPI_PAGE_SIZE);

    //
    // The operating system's own flash driver can disturb a cycle.
    //
    for (Try = 0; Try < SPI_TRIES; Try++) {
      CopyMem (Block, Data, Chunk);
      if (SpiCycle (V_SPI_HSFSTS_WRITE, Address, Block, Chunk) &&
          SpiCycle (V_SPI_HSFSTS_READ, Address, Block, Chunk) &&
          (CompareMem (Block, Data, Chunk) == 0))
      {
        break;
      }
    }

    if (Try == SPI_TRIES) {
      return FALSE;
    }

    Offset += Chunk;
    Data    = (CONST UINT8 *)Data + Chunk;
    Size   -= Chunk;
  }

  return TRUE;
}

/**
  coreboot's CRC-32: polynomial 0x04C11DB7, most significant bit first, from 0.
**/
STATIC
UINT32
Crc32 (
  IN CONST VOID  *Data,
  IN UINTN       Size
  )
{
  CONST UINT8  *Byte;
  UINT32       Crc;
  UINTN        Bit;

  Crc = 0;
  for (Byte = Data; Size != 0; Byte++, Size--) {
    Crc ^= (UINT32)*Byte << 24;
    for (Bit = 0; Bit < 8; Bit++) {
      Crc = (Crc << 1) ^ (((Crc & BIT31) != 0) ? 0x04C11DB7 : 0);
    }
  }

  return Crc;
}

/**
  Return the room for one more change. coreboot must be able to store every
  change in the window, so this follows its calculation.
**/
STATIC
UINT32
WindowSpace (
  VOID
  )
{
  UINT32  Expansion;
  UINT32  Extra;

  Expansion = (mWindowIndex + 1) * EXPANSION;
  Extra     = (Expansion > WINDOW_BLOCK_SIZE) ? Expansion - WINDOW_BLOCK_SIZE : 0;
  if ((mWindowIndex >= WINDOW_SLOTS) || (Extra > mWindowSize - mWindowEnd)) {
    return 0;
  }

  return mWindowSize - mWindowEnd - Extra;
}

STATIC
UINT32
VariableSize (
  IN CONST COREBOOT_ASS_VARIABLE  *Variable
  )
{
  return sizeof (*Variable) + Variable->NameSize + Variable->DataSize;
}

/**
  Record a change in the window. After an error it takes no more.
**/
STATIC
EFI_STATUS
WindowAdd (
  IN CONST COREBOOT_ASS_VARIABLE  *Variable
  )
{
  WINDOW_RECORD  Record;
  UINT32         Slot;

  if (!mWindowReady) {
    return EFI_WRITE_PROTECTED;
  }

  Record.Offset = mWindowEnd;
  Record.Size   = VariableSize (Variable);
  if (ALIGN_VALUE (Record.Size, sizeof (UINT32)) > WindowSpace ()) {
    return EFI_OUT_OF_RESOURCES;
  }

  Record.Crc       = Crc32 (Variable, Record.Size);
  Record.HeaderCrc = Crc32 (&Record, OFFSET_OF (WINDOW_RECORD, HeaderCrc));
  Record.Commit    = 0;

  //
  // The record counts only once Commit is written, so that goes last.
  //
  Slot = sizeof (WINDOW_HEADER) + mWindowIndex * sizeof (Record);
  if (!WindowWrite (Slot, &Record, OFFSET_OF (WINDOW_RECORD, Commit)) ||
      !WindowWrite (Record.Offset, Variable, Record.Size) ||
      !WindowWrite (Slot + OFFSET_OF (WINDOW_RECORD, Commit), &Record.Commit, sizeof (Record.Commit)))
  {
    mWindowReady = FALSE;
    return EFI_DEVICE_ERROR;
  }

  mWindowEnd += ALIGN_VALUE (Record.Size, sizeof (UINT32));
  mWindowIndex++;
  return EFI_SUCCESS;
}

EFI_STATUS
RuntimeStoreInit (
  IN UINTN   SpiBar,
  IN UINT32  Window,
  IN UINT32  WindowSize,
  IN UINTN   Capacity
  )
{
  if ((SpiBar == 0) || ((SpiBar & EFI_PAGE_MASK) != 0) || (WindowSize <= WINDOW_BLOCK_SIZE) ||
      ((WindowSize % WINDOW_BLOCK_SIZE) != 0) || (Window > MAX_UINT32 - WindowSize))
  {
    return EFI_INVALID_PARAMETER;
  }

  mBuffer = AllocateRuntimePages (EFI_SIZE_TO_PAGES (Capacity));
  if (mBuffer == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  mBufferSize = Capacity;
  mSpiBar     = SpiBar;
  mWindow     = Window;
  mWindowSize = WindowSize;
  return EFI_SUCCESS;
}

VOID
RuntimeStoreAddLock (
  IN CONST EFI_GUID  *Guid,
  IN CONST VOID      *Name,
  IN UINT16          NameSize
  )
{
  COREBOOT_ASS_POLICY  *Lock;
  UINTN                Size;

  if (mBuffer == NULL) {
    return;
  }

  Size = ALIGN_VALUE (sizeof (*Lock) + NameSize, sizeof (UINT32));
  if ((mUsed > mLocksEnd) || (Size > mBufferSize - mLocksEnd)) {
    //
    // The copied variables are in the way, or there is no room. Leave the
    // variables to SMM.
    //
    mSpiMapped = FALSE;
    mSpiBar    = 0;
    return;
  }

  Lock = (VOID *)(mBuffer + mLocksEnd);
  CopyGuid (&Lock->Guid, Guid);
  Lock->NameSize = NameSize;
  Lock->Lock     = COREBOOT_ASS_POLICY_LOCK_NOW;
  Lock->Unused   = 0;
  CopyMem (Lock + 1, Name, NameSize);
  mLocksEnd += Size;
}

VOID
RuntimeStoreEndOfDxe (
  VOID
  )
{
  if ((mBuffer != NULL) && (mCheckPointers == NULL)) {
    mCheckPointers = VarCheckLibInitializeAtEndOfDxe (&mCheckPointerCount);
  }
}

VOID
RuntimeStoreReadyToBoot (
  VOID
  )
{
  EFI_GCD_MEMORY_SPACE_DESCRIPTOR  Descriptor;
  EFI_STATUS                       Status;

  if ((mBuffer == NULL) || (mSpiBar == 0) || mSpiMapped) {
    return;
  }

  Status = gDS->GetMemorySpaceDescriptor (mSpiBar, &Descriptor);
  if (!EFI_ERROR (Status) && (Descriptor.GcdMemoryType == EfiGcdMemoryTypeNonExistent)) {
    Status = gDS->AddMemorySpace (
                    EfiGcdMemoryTypeMemoryMappedIo,
                    mSpiBar,
                    EFI_PAGE_SIZE,
                    EFI_MEMORY_UC | EFI_MEMORY_RUNTIME
                    );
  } else if (!EFI_ERROR (Status) && (Descriptor.GcdMemoryType == EfiGcdMemoryTypeMemoryMappedIo)) {
    //
    // The PCI host bridge driver adds its apertures without this capability.
    //
    Status = gDS->SetMemorySpaceCapabilities (
                    mSpiBar,
                    EFI_PAGE_SIZE,
                    Descriptor.Capabilities | EFI_MEMORY_UC | EFI_MEMORY_RUNTIME
                    );
  } else if (!EFI_ERROR (Status)) {
    Status = EFI_UNSUPPORTED;
  }

  //
  // Do not name a cache type: coreboot's MTRRs already leave this uncached, and
  // the CPU driver refuses any request that does.
  //
  if (!EFI_ERROR (Status)) {
    Status = gDS->SetMemorySpaceAttributes (mSpiBar, EFI_PAGE_SIZE, EFI_MEMORY_RUNTIME);
  }

  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "ASS: cannot map the SPI controller: %r\n", Status));
    return;
  }

  mSpiMapped = TRUE;
}

VOID
RuntimeStoreClear (
  VOID
  )
{
  mUsed = mLocksEnd;
}

EFI_STATUS
RuntimeStoreAdd (
  IN CONST COREBOOT_ASS_VARIABLE  *Variable
  )
{
  COREBOOT_ASS_VARIABLE  *Copy;
  UINT32                 DataSize;
  UINTN                  Size;

  DataSize = ((Variable->Attributes & EFI_VARIABLE_RUNTIME_ACCESS) != 0) ? Variable->DataSize : 0;
  Size     = sizeof (*Variable) + Variable->NameSize + DataSize;
  if (ALIGN_VALUE (Size, sizeof (UINT32)) > mBufferSize - mUsed) {
    return EFI_OUT_OF_RESOURCES;
  }

  Copy = (VOID *)(mBuffer + mUsed);
  CopyMem (Copy, Variable, Size);
  Copy->DataSize = DataSize;
  mUsed         += ALIGN_VALUE (Size, sizeof (UINT32));
  return EFI_SUCCESS;
}

STATIC
BOOLEAN
IsMorLock (
  IN CONST EFI_GUID  *Guid,
  IN CONST CHAR16    *Name
  )
{
  return CompareGuid (Guid, &gEfiMemoryOverwriteRequestControlLockGuid) &&
         (StrCmp (Name, MEMORY_OVERWRITE_REQUEST_CONTROL_LOCK_NAME) == 0);
}

VOID
RuntimeStoreSetMorKey (
  IN CONST EFI_GUID  *Guid,
  IN CONST CHAR16    *Name,
  IN CONST VOID      *Data,
  IN UINTN           DataSize
  )
{
  if ((DataSize == sizeof (mMorKey)) && IsMorLock (Guid, Name)) {
    CopyMem (mMorKey, Data, sizeof (mMorKey));
  }
}

BOOLEAN
RuntimeStoreUsable (
  VOID
  )
{
  WINDOW_HEADER  Header;
  UINTN          Try;

  if (!mSpiMapped || (mCheckPointers == NULL)) {
    return FALSE;
  }

  for (Try = 0; Try < SPI_TRIES; Try++) {
    if (SpiCycle (V_SPI_HSFSTS_READ, mWindow, (UINT32 *)&Header, sizeof (Header))) {
      break;
    }
  }

  mWindowReady = (Try < SPI_TRIES) && (Header.Magic == WINDOW_MAGIC) && (Header.Tries == MAX_UINT32);
  mWindowIndex = 0;
  mWindowEnd   = WINDOW_BLOCK_SIZE;
  return mWindowReady;
}

STATIC
COREBOOT_ASS_VARIABLE *
NextVariable (
  IN COREBOOT_ASS_VARIABLE  *Variable OPTIONAL
  )
{
  UINTN  Offset;

  Offset = mLocksEnd;
  if (Variable != NULL) {
    Offset = (UINTN)((UINT8 *)Variable - mBuffer) + ALIGN_VALUE (VariableSize (Variable), sizeof (UINT32));
  }

  return (Offset < mUsed) ? (VOID *)(mBuffer + Offset) : NULL;
}

STATIC
COREBOOT_ASS_VARIABLE *
FindVariable (
  IN CONST EFI_GUID  *Guid,
  IN CONST CHAR16    *Name,
  IN UINTN           NameSize
  )
{
  COREBOOT_ASS_VARIABLE  *Variable;

  for (Variable = NextVariable (NULL); Variable != NULL; Variable = NextVariable (Variable)) {
    if ((Variable->NameSize == NameSize) && CompareGuid (&Variable->Guid, Guid) &&
        (CompareMem (Variable->Name, Name, NameSize) == 0))
    {
      break;
    }
  }

  return Variable;
}

STATIC
BOOLEAN
IsVisible (
  IN CONST COREBOOT_ASS_VARIABLE  *Variable OPTIONAL
  )
{
  return (Variable != NULL) && ((Variable->Attributes & EFI_VARIABLE_RUNTIME_ACCESS) != 0);
}

/**
  Compare a name with that of a lock, where '#' is any hexadecimal digit.
**/
STATIC
BOOLEAN
MatchName (
  IN CONST CHAR16  *Pattern,
  IN CONST CHAR16  *Name
  )
{
  for ( ; (*Pattern != 0) && (*Name != 0); Pattern++, Name++) {
    if (*Pattern == L'#') {
      if (!(((*Name >= L'0') && (*Name <= L'9')) || ((*Name >= L'A') && (*Name <= L'F')) ||
            ((*Name >= L'a') && (*Name <= L'f'))))
      {
        return FALSE;
      }
    } else if (*Pattern != *Name) {
      return FALSE;
    }
  }

  return *Pattern == *Name;
}

STATIC
BOOLEAN
IsLocked (
  IN CONST EFI_GUID  *Guid,
  IN CONST CHAR16    *Name
  )
{
  CONST COREBOOT_ASS_POLICY  *Lock;
  UINTN                      Offset;

  for (Offset = 0; Offset < mLocksEnd; Offset += ALIGN_VALUE (sizeof (*Lock) + Lock->NameSize, sizeof (UINT32))) {
    Lock = (CONST VOID *)(mBuffer + Offset);
    if (CompareGuid (&Lock->Guid, Guid) &&
        ((Lock->NameSize == 0) || MatchName ((CONST CHAR16 *)(Lock + 1), Name)))
    {
      return TRUE;
    }
  }

  return FALSE;
}

EFI_STATUS
RuntimeStoreGet (
  IN     CONST EFI_GUID  *Guid,
  IN     CONST CHAR16    *Name,
  IN     UINTN           NameSize,
  OUT    UINT32          *Attributes,
  IN OUT UINTN           *DataSize,
  OUT    VOID            *Data
  )
{
  COREBOOT_ASS_VARIABLE  *Variable;
  UINTN                  Room;

  Variable = FindVariable (Guid, Name, NameSize);
  if (!IsVisible (Variable)) {
    return EFI_NOT_FOUND;
  }

  Room        = *DataSize;
  *Attributes = Variable->Attributes;
  *DataSize   = Variable->DataSize;
  if (Variable->DataSize > Room) {
    return EFI_BUFFER_TOO_SMALL;
  }

  CopyMem (Data, Variable->Name + Variable->NameSize, Variable->DataSize);
  return EFI_SUCCESS;
}

EFI_STATUS
RuntimeStoreGetNext (
  IN OUT EFI_GUID  *Guid,
  IN OUT CHAR16    *Name,
  IN OUT UINTN     *NameSize
  )
{
  COREBOOT_ASS_VARIABLE  *Variable;
  UINTN                  Room;

  Variable = NULL;
  if (Name[0] != 0) {
    Variable = FindVariable (Guid, Name, StrSize (Name));
    if (!IsVisible (Variable)) {
      return EFI_INVALID_PARAMETER;
    }
  }

  do {
    Variable = NextVariable (Variable);
  } while ((Variable != NULL) && !IsVisible (Variable));

  if (Variable == NULL) {
    return EFI_NOT_FOUND;
  }

  Room      = *NameSize;
  *NameSize = Variable->NameSize;
  if (Variable->NameSize > Room) {
    return EFI_BUFFER_TOO_SMALL;
  }

  CopyGuid (Guid, &Variable->Guid);
  CopyMem (Name, Variable->Name, Variable->NameSize);
  return EFI_SUCCESS;
}

/**
  Change the lock of the memory overwrite request.

  The lock ends with this boot, so it is not recorded in the window.
**/
STATIC
EFI_STATUS
SetMorLock (
  IN OUT COREBOOT_ASS_VARIABLE  *Variable OPTIONAL,
  IN     UINT32                 Attributes,
  IN     CONST UINT8            *Data,
  IN     UINTN                  DataSize
  )
{
  UINT8  *Lock;

  if (!IsVisible (Variable) || (Variable->DataSize != 1) || (Attributes == 0) || (DataSize == 0)) {
    return EFI_WRITE_PROTECTED;
  }

  if ((Attributes != NV_BS_RT) || ((DataSize != 1) && (DataSize != sizeof (mMorKey)))) {
    return EFI_INVALID_PARAMETER;
  }

  Lock = Variable->Name + Variable->NameSize;
  if (*Lock == MorUnlocked) {
    if (DataSize == sizeof (mMorKey)) {
      CopyMem (mMorKey, Data, sizeof (mMorKey));
      *Lock = MorLockedWithKey;
    } else if (*Data > MorLocked) {
      return EFI_INVALID_PARAMETER;
    } else {
      *Lock = *Data;
    }

    return EFI_SUCCESS;
  }

  if ((*Lock != MorLockedWithKey) || (DataSize != sizeof (mMorKey))) {
    return EFI_ACCESS_DENIED;
  }

  //
  // There is only one attempt.
  //
  *Lock = (CompareMem (mMorKey, Data, sizeof (mMorKey)) == 0) ? MorUnlocked : MorLocked;
  ZeroMem (mMorKey, sizeof (mMorKey));
  return (*Lock == MorUnlocked) ? EFI_SUCCESS : EFI_ACCESS_DENIED;
}

/**
  Check a change of the memory overwrite request. The next boot cannot know
  whether the request was locked, so coreboot accepts only a request to
  overwrite the memory. Refuse any other value here, not after a restart.
**/
STATIC
EFI_STATUS
CheckMor (
  IN UINT32      Attributes,
  IN CONST VOID  *Data,
  IN UINTN       DataSize
  )
{
  COREBOOT_ASS_VARIABLE  *Lock;

  Lock = FindVariable (
           &gEfiMemoryOverwriteRequestControlLockGuid,
           MEMORY_OVERWRITE_REQUEST_CONTROL_LOCK_NAME,
           sizeof (MEMORY_OVERWRITE_REQUEST_CONTROL_LOCK_NAME)
           );
  if (!IsVisible (Lock) || (Lock->DataSize != 1)) {
    return EFI_WRITE_PROTECTED;
  }

  if ((Attributes != NV_BS_RT) || (DataSize != 1)) {
    return EFI_INVALID_PARAMETER;
  }

  if ((*(CONST UINT8 *)Data & BIT0) == 0) {
    return EFI_ACCESS_DENIED;
  }

  return (Lock->Name[Lock->NameSize] == MorUnlocked) ? EFI_SUCCESS : EFI_ACCESS_DENIED;
}

/**
  Check whether a variable belongs to Secure Boot, which only firmware setup can
  change.
**/
STATIC
BOOLEAN
IsSecureBoot (
  IN CONST EFI_GUID  *Guid,
  IN CONST CHAR16    *Name
  )
{
  return CompareGuid (Guid, &gEfiImageSecurityDatabaseGuid) ||
         CompareGuid (Guid, &gEfiCustomModeEnableGuid) ||
         CompareGuid (Guid, &gEfiSecureBootEnableDisableGuid) ||
         (CompareGuid (Guid, &gEfiGlobalVariableGuid) &&
          ((StrCmp (Name, EFI_PLATFORM_KEY_NAME) == 0) || (StrCmp (Name, EFI_KEY_EXCHANGE_KEY_NAME) == 0)));
}

EFI_STATUS
RuntimeStoreSet (
  IN CONST EFI_GUID  *Guid,
  IN CONST CHAR16    *Name,
  IN UINTN           NameSize,
  IN UINT32          Attributes,
  IN CONST VOID      *Data,
  IN UINTN           DataSize
  )
{
  COREBOOT_ASS_VARIABLE  *Old;
  COREBOOT_ASS_VARIABLE  *New;
  EFI_STATUS             Status;
  BOOLEAN                Append;
  BOOLEAN                Delete;
  UINTN                  Kept;
  UINTN                  Room;
  UINTN                  Size;

  if ((NameSize <= sizeof (CHAR16)) || ((NameSize % sizeof (CHAR16)) != 0) ||
      (StrnSizeS (Name, NameSize / sizeof (CHAR16)) != NameSize))
  {
    return EFI_INVALID_PARAMETER;
  }

  if (IsLocked (Guid, Name)) {
    return EFI_WRITE_PROTECTED;
  }

  if (IsSecureBoot (Guid, Name)) {
    return EFI_SECURITY_VIOLATION;
  }

  Old = FindVariable (Guid, Name, NameSize);
  if (IsMorLock (Guid, Name)) {
    return SetMorLock (Old, Attributes, Data, DataSize);
  }

  if (CompareGuid (Guid, &gEfiMemoryOverwriteControlDataGuid) &&
      (StrCmp (Name, MEMORY_OVERWRITE_REQUEST_VARIABLE_NAME) == 0))
  {
    Status = CheckMor (Attributes, Data, DataSize);
  } else {
    Status = VarCheckLibSetVariableCheck (
               (CHAR16 *)Name,
               (EFI_GUID *)Guid,
               Attributes,
               DataSize,
               (VOID *)Data,
               VarCheckFromUntrusted
               );
  }

  if (EFI_ERROR (Status)) {
    return Status;
  }

  if ((Attributes & (EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS |
                     EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS)) != 0)
  {
    return EFI_UNSUPPORTED;
  }

  if (((Attributes & ~(UINT32)(NV_BS_RT | EFI_VARIABLE_APPEND_WRITE)) != 0) || (DataSize > MAX_DATA)) {
    return EFI_INVALID_PARAMETER;
  }

  Append      = (Attributes & EFI_VARIABLE_APPEND_WRITE) != 0;
  Attributes &= NV_BS_RT;
  if ((Attributes != 0) && ((Attributes & (EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS)) !=
                            (EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS)))
  {
    return EFI_INVALID_PARAMETER;
  }

  Delete = (Attributes == 0) || ((DataSize == 0) && !Append);
  if (Old == NULL) {
    if (Delete) {
      return mWindowReady ? EFI_NOT_FOUND : EFI_DEVICE_ERROR;
    }

    if (Attributes != NV_BS_RT) {
      return EFI_INVALID_PARAMETER;
    }
  } else {
    if (Old->Attributes != NV_BS_RT) {
      return EFI_WRITE_PROTECTED;
    }

    if (!Delete && (Attributes != NV_BS_RT)) {
      return EFI_INVALID_PARAMETER;
    }
  }

  if (Append && !Delete && (DataSize == 0)) {
    return EFI_SUCCESS;
  }

  //
  // Put the whole new value together behind the last variable.
  //
  Kept = (Append && !Delete && (Old != NULL)) ? Old->DataSize : 0;
  if (Delete) {
    DataSize = 0;
  }

  if ((DataSize > MAX_DATA - Kept) || (NameSize > COREBOOT_ASS_MAX_VARIABLE - Kept - DataSize)) {
    return EFI_OUT_OF_RESOURCES;
  }

  Room = mBufferSize - mUsed;
  Size = sizeof (*New) + NameSize + Kept + DataSize;
  if (ALIGN_VALUE (Size, sizeof (UINT32)) > Room) {
    return EFI_OUT_OF_RESOURCES;
  }

  New = (VOID *)(mBuffer + mUsed);
  CopyGuid (&New->Guid, Guid);
  New->Attributes = Delete ? 0 : Attributes;
  New->NameSize   = (UINT32)NameSize;
  New->DataSize   = (UINT32)(Kept + DataSize);
  CopyMem (New->Name, Name, NameSize);
  if (Kept != 0) {
    CopyMem (New->Name + NameSize, Old->Name + NameSize, Kept);
  }

  if (DataSize != 0) {
    CopyMem (New->Name + NameSize + Kept, Data, DataSize);
  }

  //
  // After a failed write the flash may hold another value than this copy.
  //
  if (mWindowReady && (Old != NULL) && (VariableSize (Old) == Size) && (CompareMem (Old, New, Size) == 0)) {
    return EFI_SUCCESS;
  }

  Status = WindowAdd (New);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  if (!Delete) {
    mUsed += ALIGN_VALUE (Size, sizeof (UINT32));
  }

  if (Old != NULL) {
    Size = ALIGN_VALUE (VariableSize (Old), sizeof (UINT32));
    CopyMem (Old, (UINT8 *)Old + Size, mUsed - (UINTN)((UINT8 *)Old - mBuffer) - Size);
    mUsed -= Size;
  }

  return EFI_SUCCESS;
}

EFI_STATUS
RuntimeStoreQuery (
  IN  UINT32  Attributes,
  OUT UINT64  *MaximumStorage,
  OUT UINT64  *RemainingStorage,
  OUT UINT64  *MaximumVariable
  )
{
  UINT32  Free;

  if ((Attributes & ~(UINT32)(NV_BS_RT | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS |
                              EFI_VARIABLE_APPEND_WRITE)) != 0)
  {
    return EFI_UNSUPPORTED;
  }

  if ((Attributes & (EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS)) !=
      (EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS))
  {
    return EFI_INVALID_PARAMETER;
  }

  //
  // Nothing can add a volatile variable at runtime.
  //
  Free = 0;
  if (((Attributes & EFI_VARIABLE_NON_VOLATILE) != 0) && mWindowReady) {
    Free = WindowSpace ();
  }

  *MaximumStorage   = mWindowSize;
  *RemainingStorage = 0;
  *MaximumVariable  = 0;
  if (Free >= sizeof (COREBOOT_ASS_VARIABLE) + sizeof (UINT32)) {
    *RemainingStorage = Free + EXPANSION;
    *MaximumVariable  = MIN (MAX_DATA, Free - sizeof (COREBOOT_ASS_VARIABLE));
  }

  return EFI_SUCCESS;
}

VOID
RuntimeStoreConvertPointers (
  VOID
  )
{
  UINTN  Index;

  if (mCheckPointers != NULL) {
    for (Index = 0; Index < mCheckPointerCount; Index++) {
      EfiConvertPointer (EFI_OPTIONAL_PTR, (VOID **)mCheckPointers[Index]);
    }

    mCheckPointers = NULL;
  }

  EfiConvertPointer (EFI_OPTIONAL_PTR, (VOID **)&mBuffer);
  if (mSpiMapped) {
    EfiConvertPointer (0, (VOID **)&mSpiBar);
  }
}
