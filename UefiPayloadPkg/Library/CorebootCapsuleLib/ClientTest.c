/** @file
  Host test for the capsule client: requests, staging lifetime and blocks.

  Copyright (c) 2026, Star Labs Systems. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#undef NULL
#include "CorebootCapsuleLib.c"

//
// coreboot's signed capsule header: signature, size, version, floor, image GUID.
//
#define TEST_HEADER_SIZE  32
#define TEST_BLOCK_SIZE   65536
#define TEST_FLASH_SIZE   (2 * TEST_BLOCK_SIZE)
#define TEST_TRANSACTION  7
#define TEST_COUNT        9

EFI_GUID  gEfiCertPkcs7Guid               = { .Data1 = 2 };
EFI_GUID  gCorebootAssMailboxProtocolGuid = { .Data1 = 3 };

static EFI_BOOT_SERVICES              Services;
EFI_BOOT_SERVICES                     *gBS = &Services;
static COREBOOT_ASS_MAILBOX_PROTOCOL  Ass;

enum {
  ModeWorks,
  ModeNoAnswer,
  ModeOddFlash,
  ModeNoBlocks,
  ModeNoTransaction
};

static unsigned    Mode;
static unsigned    Programs;
static unsigned    Closes;
static unsigned    Frees;
static EFI_STATUS  ProgramStatus;

VOID *
EFIAPI
CopyMem (
  VOID        *Destination,
  CONST VOID  *Source,
  UINTN       Length
  )
{
  return memcpy (Destination, Source, Length);
}

VOID *
EFIAPI
ZeroMem (
  VOID   *Buffer,
  UINTN  Length
  )
{
  return memset (Buffer, 0, Length);
}

BOOLEAN
EFIAPI
CompareGuid (
  CONST GUID  *Guid1,
  CONST GUID  *Guid2
  )
{
  return !memcmp (Guid1, Guid2, sizeof (*Guid1));
}

UINT32
EFIAPI
ReadUnaligned32 (
  CONST VOID  *Buffer
  )
{
  UINT32  Value;

  memcpy (&Value, Buffer, sizeof (Value));
  return Value;
}

static EFI_STATUS
EFIAPI
AllocatePagesMock (
  EFI_ALLOCATE_TYPE     Type,
  EFI_MEMORY_TYPE       MemoryType,
  UINTN                 Pages,
  EFI_PHYSICAL_ADDRESS  *Memory
  )
{
  (void)Type;
  (void)MemoryType;
  *Memory = (UINTN)malloc (EFI_PAGES_TO_SIZE (Pages));
  return *Memory ? EFI_SUCCESS : EFI_OUT_OF_RESOURCES;
}

static EFI_STATUS
EFIAPI
FreePagesMock (
  EFI_PHYSICAL_ADDRESS  Memory,
  UINTN                 Pages
  )
{
  (void)Pages;
  free ((VOID *)(UINTN)Memory);
  Frees++;
  return EFI_SUCCESS;
}

static EFI_STATUS
EFIAPI
CallMock (
  UINT32      Command,
  VOID        *Params,
  UINTN       Size,
  CONST VOID  *Extra,
  UINTN       ExtraSize
  )
{
  COREBOOT_ASS_CAPSULE_GEOMETRY  *Geometry;
  COREBOOT_ASS_CAPSULE_START     *Start;
  COREBOOT_ASS_CAPSULE_BLOCK     *Block;
  UINT64                         Count;

  (void)Extra;
  if (Mode == ModeNoAnswer) {
    return EFI_DEVICE_ERROR;
  }

  switch (Command) {
    case COREBOOT_ASS_CAPSULE_INFO:
      Geometry = Params;
      if ((Size != sizeof (*Geometry)) || ExtraSize) {
        abort ();
      }

      Geometry->FlashSize = Mode == ModeOddFlash ? TEST_FLASH_SIZE + 1 : TEST_FLASH_SIZE;
      Geometry->BlockSize = Mode == ModeNoBlocks ? 0 : TEST_BLOCK_SIZE;
      return EFI_SUCCESS;

    case COREBOOT_ASS_CAPSULE_BEGIN:
      Start = Params;
      if ((Size != sizeof (*Start)) || ExtraSize) {
        abort ();
      }

      //
      // The client puts the capsule's monotonic count after the payload.
      //
      memcpy (&Count, (UINT8 *)(UINTN)Start->Address + Start->Size - sizeof (Count), sizeof (Count));
      if ((Start->HeaderSize != TEST_HEADER_SIZE) || (Count != TEST_COUNT)) {
        abort ();
      }

      Start->Transaction = Mode == ModeNoTransaction ? 0 : TEST_TRANSACTION;
      return EFI_SUCCESS;

    case COREBOOT_ASS_CAPSULE_PROGRAM:
      Block = Params;
      if ((Size != sizeof (*Block)) || ExtraSize) {
        abort ();
      }

      if (Block->Transaction != TEST_TRANSACTION) {
        return EFI_ACCESS_DENIED;
      }

      Programs++;
      return Block->Block == 0 ? ProgramStatus : EFI_SUCCESS;

    case COREBOOT_ASS_CAPSULE_CLOSE:
      if ((Size != sizeof (UINT32)) || (*(UINT32 *)Params != TEST_TRANSACTION)) {
        abort ();
      }

      Closes++;
      return EFI_SUCCESS;

    default:
      return EFI_UNSUPPORTED;
  }
}

static EFI_STATUS
EFIAPI
LocateProtocolMock (
  EFI_GUID  *Protocol,
  VOID      *Registration,
  VOID      **Interface
  )
{
  (void)Protocol;
  (void)Registration;
  *Interface = &Ass;
  return EFI_SUCCESS;
}

static EFI_STATUS
EFIAPI
Cancel (
  UINTN  Percentage
  )
{
  (void)Percentage;
  return EFI_ABORTED;
}

#define CHECK(x)                                                \
  do {                                                          \
    if (!(x)) {                                                 \
      fprintf (stderr, "client %u: %s\n", __LINE__, #x);        \
      return 1;                                                 \
    }                                                           \
  } while (0)

int
main (
  void
  )
{
  UINTN                              AuthSize;
  UINTN                              Size;
  UINT32                             Flash;
  UINT32                             BlockSize;
  EFI_FIRMWARE_IMAGE_AUTHENTICATION  *Image;
  UINT8                              *Payload;

  AuthSize = OFFSET_OF (WIN_CERTIFICATE_UEFI_GUID, CertData) + 1;
  Size     = sizeof (UINT64) + AuthSize + TEST_HEADER_SIZE + TEST_FLASH_SIZE;
  Image    = calloc (1, Size);
  CHECK (Image);

  Ass.Call                = CallMock;
  Services.LocateProtocol = LocateProtocolMock;
  Services.AllocatePages  = AllocatePagesMock;
  Services.FreePages      = FreePagesMock;

  //
  // Geometry: no answer, a flash size that isn't whole blocks, no blocks.
  //
  for (Mode = ModeNoAnswer; Mode <= ModeNoBlocks; Mode++) {
    CHECK (EFI_ERROR (CorebootCapsuleGeometry (&Flash, &BlockSize)) && !mFlashSize);
  }

  Mode = ModeWorks;
  CHECK (CorebootCapsuleGeometry (&Flash, &BlockSize) == EFI_SUCCESS);
  CHECK (Flash == TEST_FLASH_SIZE && BlockSize == TEST_BLOCK_SIZE);
  CHECK (CorebootCapsuleApply (NULL) == EFI_ACCESS_DENIED);
  CHECK (CorebootCapsuleAuthenticate (Image, Size) == EFI_SECURITY_VIOLATION);

  Image->MonotonicCount               = TEST_COUNT;
  Image->AuthInfo.Hdr.dwLength        = AuthSize;
  Image->AuthInfo.Hdr.wRevision       = 0x0200;
  Image->AuthInfo.Hdr.wCertificateType = WIN_CERT_TYPE_EFI_GUID;
  Image->AuthInfo.CertType            = gEfiCertPkcs7Guid;
  Image->AuthInfo.CertData[0]         = 0xa5;

  Payload = (UINT8 *)Image + sizeof (UINT64) + AuthSize;
  memcpy (Payload, "MSS1", 4);
  Payload[4] = TEST_HEADER_SIZE;

  //
  // A refused BEGIN frees the staged copy.
  //
  Mode = ModeNoTransaction;
  CHECK (CorebootCapsuleAuthenticate (Image, Size) == EFI_DEVICE_ERROR);
  CHECK (!mTransaction && !mSourcePages && Frees == 1);

  Mode  = ModeWorks;
  Frees = 0;
  CHECK (CorebootCapsuleAuthenticate (Image, Size) == EFI_SUCCESS && mTransaction == TEST_TRANSACTION && mSourcePages);
  CHECK ((VOID *)(UINTN)mSource != Payload);
  CHECK (!memcmp ((VOID *)(UINTN)mSource, Payload, TEST_HEADER_SIZE + TEST_FLASH_SIZE));
  CHECK (CorebootCapsuleApply (NULL) == EFI_SUCCESS && Programs == 2 && Closes == 1);
  CHECK (Frees == 1 && !mTransaction && !mSourcePages);

  //
  // A failed block stops the update.
  //
  CHECK (CorebootCapsuleAuthenticate (Image, Size) == EFI_SUCCESS);
  ProgramStatus = EFI_SECURITY_VIOLATION;
  CHECK (CorebootCapsuleApply (NULL) == EFI_SECURITY_VIOLATION && Programs == 3 && Frees == 2);

  //
  // A failed progress report doesn't.
  //
  CHECK (CorebootCapsuleAuthenticate (Image, Size) == EFI_SUCCESS);
  ProgramStatus = EFI_SUCCESS;
  CHECK (CorebootCapsuleApply (Cancel) == EFI_SUCCESS && Programs == 5 && Frees == 3);

  CHECK (CorebootCapsuleAuthenticate (Image, Size) == EFI_SUCCESS);
  ProgramStatus = EFI_NOT_FOUND;
  CHECK (CorebootCapsuleApply (NULL) == EFI_NOT_FOUND && Programs == 6 && Frees == 4);

  free (Image);
  puts ("Capsule client test passed");
  return 0;
}
