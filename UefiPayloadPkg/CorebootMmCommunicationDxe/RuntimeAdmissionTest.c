/** @file
  Host test for ASS runtime SET admission.

  Copyright (c) 2026, Star Labs Systems. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <assert.h>
#include <stdio.h>
#include <string.h>
#undef NULL
#include <PiDxe.h>

// The firmware build declares this GUID in AutoGen.h.
extern EFI_GUID  gVarCheckPolicyLibMmiHandlerGuid;

#include "CorebootMmCommunicationDxe.c"

#define BOOT_ATTRIBUTES  (EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS)

STATIC BOOLEAN       mRuntime;
STATIC UINTN         mSubmissions;
STATIC UINT8         mTestMailbox[COREBOOT_ASS_MAILBOX_SIZE];
STATIC CONST CHAR16  mName[] = L"HostTest";
STATIC CONST UINT8   mData[] = { 0x11, 0x22, 0x33, 0x44 };

BOOLEAN
EFIAPI
EfiAtRuntime (
  VOID
  )
{
  return mRuntime;
}

VOID
EFIAPI
EfiAcquireLock (
  EFI_LOCK  *Lock
  )
{
  (void)Lock;
}

VOID
EFIAPI
EfiReleaseLock (
  EFI_LOCK  *Lock
  )
{
  (void)Lock;
}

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

GUID *
EFIAPI
CopyGuid (
  GUID        *Destination,
  CONST GUID  *Source
  )
{
  return memcpy (Destination, Source, sizeof (*Destination));
}

UINT32
EFIAPI
TriggerSmi (
  UINT32  Command,
  UINT32  Tries
  )
{
  (void)Command;
  (void)Tries;
  assert (mMailbox->Command == COREBOOT_ASS_SET_VARIABLE);
  mSubmissions++;
  mMailbox->Command = 0;
  return 0;
}

STATIC
int
CheckSet (
  CONST char  *Description,
  UINT32      Attributes,
  UINTN       DataSize,
  EFI_STATUS  Expected
  )
{
  CONST EFI_GUID  Guid = { .Data1 = 0x12345678 };
  union {
    SMM_VARIABLE_COMMUNICATE_ACCESS_VARIABLE  Message;
    UINT8                                     Bytes[sizeof (SMM_VARIABLE_COMMUNICATE_ACCESS_VARIABLE) + sizeof (mName) + sizeof (mData)];
  } Request;
  COREBOOT_ASS_VARIABLE  *Variable;
  UINT8                  *Payload;
  EFI_STATUS             Status;
  UINTN                  ExpectedSubmissions;

  Request.Message.Guid       = Guid;
  Request.Message.DataSize   = DataSize;
  Request.Message.NameSize   = sizeof (mName);
  Request.Message.Attributes = Attributes;
  Payload                    = Request.Bytes + OFFSET_OF (SMM_VARIABLE_COMMUNICATE_ACCESS_VARIABLE, Name);
  memcpy (Payload, mName, sizeof (mName));
  memcpy (Payload + sizeof (mName), mData, DataSize);

  memset (mTestMailbox, 0xa5, sizeof (mTestMailbox));
  mSubmissions = 0;
  Status       = AccessVariable (
                   COREBOOT_ASS_SET_VARIABLE,
                   &Request.Message,
                   (UINTN)(Payload - Request.Bytes) + sizeof (mName) + DataSize
                   );
  ExpectedSubmissions = (Expected == EFI_SUCCESS) ? 1 : 0;
  if ((Status != Expected) || (mSubmissions != ExpectedSubmissions)) {
    printf ("FAIL %s (status %#llx, submissions %u)\n",
            Description, (unsigned long long)Status, (unsigned)mSubmissions);
    return 1;
  }

  if (mSubmissions != 0) {
    Variable = (VOID *)mMailbox->Data;
    assert (mMailbox->Size == sizeof (*Variable) + sizeof (mName) + DataSize);
    assert (memcmp (&Variable->Guid, &Guid, sizeof (EFI_GUID)) == 0);
    assert (Variable->Attributes == Attributes);
    assert (Variable->NameSize == sizeof (mName));
    assert (Variable->DataSize == DataSize);
    assert (memcmp (Variable->Name, mName, sizeof (mName)) == 0);
    assert (memcmp (Variable->Name + sizeof (mName), mData, DataSize) == 0);
  }

  printf ("PASS %s (status %#llx, submissions %u)\n",
          Description, (unsigned long long)Status, (unsigned)mSubmissions);
  return 0;
}

int
main (void)
{
  int  Result;

  mMailbox = (VOID *)mTestMailbox;
  Result   = CheckSet ("boot-only SET before exit", BOOT_ATTRIBUTES, sizeof (mData), EFI_SUCCESS);
  mRuntime = TRUE;
  Result |= CheckSet ("boot-only SET after exit", BOOT_ATTRIBUTES, sizeof (mData), EFI_INVALID_PARAMETER);
  Result |= CheckSet ("runtime-eligible SET", BOOT_ATTRIBUTES | EFI_VARIABLE_RUNTIME_ACCESS, sizeof (mData), EFI_SUCCESS);
  Result |= CheckSet ("zero-attribute deletion", 0, 0, EFI_SUCCESS);
  return Result;
}
