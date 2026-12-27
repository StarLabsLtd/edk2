/** @file
  Exercise MM variable notifications at ExitBootServices and LegacyBoot.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <assert.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#undef NULL
#include <PiDxe.h>
#include <Coreboot.h>
#include <Library/BlParseLib.h>
#include <Library/DxeServicesTableLib.h>

STATIC BOOLEAN  mRequired;

#define _PCD_GET_MODE_BOOL_PcdVariableExitBootServicesRequired  mRequired
#define _PCD_GET_MODE_BOOL_PcdEnableVariableRuntimeCache        FALSE
#define _PCD_GET_MODE_BOOL_PcdVariableCollectStatistics         FALSE
#include "VariableSmmRuntimeDxe.c"

typedef struct {
  EFI_EVENT_NOTIFY    Notify;
  VOID                *Context;
} TEST_EVENT;

typedef enum {
  Success,
  TransportError,
  PhaseError,
  NoReply,
  ShortBuffer,
  MissingBuffer
} TEST_CASE;

EFI_GUID  gEfiEventExitBootServicesGuid     = EFI_EVENT_GROUP_EXIT_BOOT_SERVICES;
EFI_GUID  gEfiEventVirtualAddressChangeGuid = EFI_EVENT_GROUP_VIRTUAL_ADDRESS_CHANGE;
EFI_GUID  gEfiSmmVariableProtocolGuid       = EFI_SMM_VARIABLE_PROTOCOL_GUID;
EFI_GUID  gEfiMmCommunicateHeaderV3Guid     = COMMUNICATE_HEADER_V3_GUID;

STATIC TEST_EVENT  mExit;
STATIC TEST_EVENT  mLegacy;
STATIC EFI_STATUS  mRegistrationStatus;
STATIC jmp_buf     mHalt;
STATIC BOOLEAN     mDiscovering;
STATIC UINTN       mLookups;
STATIC TEST_CASE   mCase;
STATIC UINTN       mAttempts;
STATIC UINTN       mDispatches;
STATIC UINT8       mBuffer[SMM_COMMUNICATE_HEADER_SIZE_V3 + sizeof (SMM_VARIABLE_COMMUNICATE_HEADER)];

typedef enum {
  NoConsole,
  ShortHeader,
  ShortEntry,
  ShortMapping,
  AddressOverflow,
  ReadOnlyMapping,
  SmallConsole,
  InvalidCursor,
  ChangedCapacity,
  SizedEntry,
  LegacyReference
} TEST_STORAGE;

typedef struct {
  UINT64                  Before;
  struct cbmem_console    Header;
  UINT8                   Body[128];
  UINT64                  After;
} TEST_CONSOLE;

STATIC struct {
  struct cb_header    Header;
  union {
    struct cb_cbmem_entry    Entry;
    struct cb_cbmem_ref      Reference;
  } Record;
} mTable;

EFI_GUID             gUefiPayloadCorebootTableGuid;
STATIC TEST_STORAGE  mStorage;
STATIC TEST_CONSOLE  mConsole;
STATIC TEST_CONSOLE  mExpected;

VOID
EFIAPI
CpuDeadLoop (
  VOID
  )
{
  longjmp (mHalt, 1);
}

VOID *
EFIAPI
GetHobList (
  VOID
  )
{
  assert (mDiscovering && mRequired);
  return NULL;
}

VOID *
EFIAPI
GetFirstGuidHob (
  IN CONST EFI_GUID  *Guid
  )
{
  assert (FALSE);
  return NULL;
}

VOID *
EFIAPI
GetParameterBase (
  VOID
  )
{
  assert (mDiscovering && mRequired);
  return &mTable;
}

STATIC
EFI_STATUS
EFIAPI
GetMemorySpaceDescriptor (
  IN  EFI_PHYSICAL_ADDRESS             Address,
  OUT EFI_GCD_MEMORY_SPACE_DESCRIPTOR  *Descriptor
  )
{
  assert (mDiscovering && mRequired);
  mLookups++;
  Descriptor->BaseAddress   = (mStorage == AddressOverflow) ? MAX_UINTN - 8 : (UINTN)&mConsole;
  Descriptor->GcdMemoryType = EfiGcdMemoryTypeReserved;
  Descriptor->Attributes    = (mStorage == ReadOnlyMapping) ? EFI_MEMORY_RO : 0;
  Descriptor->Length        = OFFSET_OF (TEST_CONSOLE, After) - (mStorage == ShortMapping);
  return EFI_SUCCESS;
}

STATIC EFI_DXE_SERVICES  mDxe = { .GetMemorySpaceDescriptor = GetMemorySpaceDescriptor };
EFI_DXE_SERVICES         *gDS = &mDxe;

VOID *
EFIAPI
CopyMem (
  OUT VOID        *Destination,
  IN  CONST VOID  *Source,
  IN  UINTN       Length
  )
{
  return memcpy (Destination, Source, Length);
}

STATIC
VOID
PrepareConsole (
  VOID
  )
{
  struct cb_cbmem_entry  *Entry;
  struct cb_cbmem_ref    *Reference;
  UINT64                 Address;

  memset (&mConsole, 0xA5, sizeof (mConsole));
  mConsole.Header.size   = (mStorage == SmallConsole) ? 8 : sizeof (mConsole.Body);
  mConsole.Header.cursor = (mStorage == InvalidCursor) ? mConsole.Header.size : (BIT29 | 3);
  mExpected              = mConsole;
  Address                = (mStorage == AddressOverflow) ? MAX_UINTN - 4 : (UINTN)&mConsole.Header;

  mTable.Header.signature     = CB_HEADER_SIGNATURE;
  mTable.Header.header_bytes  = sizeof (mTable.Header);
  mTable.Header.table_entries = 1;
  if ((mStorage == LegacyReference) || (mStorage == ShortMapping)) {
    Reference                 = &mTable.Record.Reference;
    Reference->tag            = CB_TAG_CBMEM_CONSOLE;
    Reference->size           = sizeof (*Reference);
    Reference->cbmem_addr     = Address;
    mTable.Header.table_bytes = sizeof (*Reference);
  } else {
    Entry                     = &mTable.Record.Entry;
    Entry->tag                = CB_TAG_CBMEM_ENTRY;
    Entry->size               = sizeof (*Entry);
    Entry->address.lo         = (UINT32)Address;
    Entry->address.hi         = (UINT32)(Address >> 32);
    Entry->id                 = (mStorage == NoConsole) ? CBMEM_ID_TIMESTAMP : CBMEM_ID_CONSOLE;
    Entry->entry_size         = sizeof (mConsole.Header) + sizeof (mConsole.Body);
    mTable.Header.table_bytes = sizeof (*Entry);
    if (mStorage == ShortHeader) {
      Entry->entry_size = sizeof (mConsole.Header) - 1;
    } else if (mStorage == ShortEntry) {
      Entry->entry_size--;
    }
  }
}

STATIC
VOID
CheckDiagnostic (
  IN CONST CHAR8  *Operation,
  IN EFI_STATUS   Status
  )
{
  CHAR8  Message[96];
  UINTN  Length;
  UINTN  Start;

  if ((mStorage == SizedEntry) || (mStorage == LegacyReference)) {
    Length = snprintf (Message, sizeof (Message), "Variable ExitBootServices %s failed: 0x%llX\r\n", Operation, (unsigned long long)Status);
    assert (Length < sizeof (Message));
    Start = mExpected.Header.cursor & ~BIT29;
    if (Start + Length > sizeof (mExpected.Body)) {
      Start                   = 0;
      mExpected.Header.cursor = BIT29 | BIT31;
    }

    memcpy (&mExpected.Body[Start], Message, Length);
    mExpected.Header.cursor += Length;
    if (Start + Length == sizeof (mExpected.Body)) {
      mExpected.Header.cursor = BIT29 | BIT31;
    }
  }

  assert (memcmp (&mConsole, &mExpected, sizeof (mConsole)) == 0);
}

VOID *
EFIAPI
ZeroMem (
  OUT  VOID   *Buffer,
  IN   UINTN  Size
  )
{
  assert (Buffer != NULL);
  return memset (Buffer, 0, Size);
}

EFI_GUID *
EFIAPI
CopyGuid (
  OUT  EFI_GUID        *Dest,
  IN   CONST EFI_GUID  *Source
  )
{
  return memcpy (Dest, Source, sizeof (*Dest));
}

EFI_LOCK *
EFIAPI
EfiInitializeLock (
  OUT  EFI_LOCK  *Lock,
  IN   EFI_TPL   Priority
  )
{
  return Lock;
}

EFI_EVENT
EFIAPI
EfiCreateProtocolNotifyEvent (
  IN   EFI_GUID          *Guid,
  IN   EFI_TPL           Tpl,
  IN   EFI_EVENT_NOTIFY  Notify,
  IN   VOID              *Context,
  OUT  VOID              **Registration
  )
{
  return NULL;
}

EFI_STATUS
EFIAPI
EfiCreateEventReadyToBootEx (
  IN   EFI_TPL           Tpl,
  IN   EFI_EVENT_NOTIFY  Notify,
  IN   VOID              *Context,
  OUT  EFI_EVENT         *Event
  )
{
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
EfiConvertPointer (
  IN      UINTN  Disposition,
  IN OUT  VOID   **Address
  )
{
  assert (FALSE);
  return EFI_UNSUPPORTED;
}

STATIC
EFI_STATUS
EFIAPI
CreateEventEx (
  IN   UINT32            Type,
  IN   EFI_TPL           Tpl,
  IN   EFI_EVENT_NOTIFY  Notify,
  IN   CONST VOID        *Context,
  IN   CONST EFI_GUID    *Group,
  OUT  EFI_EVENT         *Event
  )
{
  if (Group == &gEfiEventVirtualAddressChangeGuid) {
    return EFI_SUCCESS;
  }

  assert ((Group == &gEfiEventExitBootServicesGuid) && (Type == EVT_NOTIFY_SIGNAL) && (Tpl == TPL_NOTIFY));
  mDiscovering = FALSE;
  assert (mLookups == (mRequired && (mStorage != NoConsole)));
  if (mStorage == ChangedCapacity) {
    mExpected.Header.size++;
    mConsole.Header.size++;
  }

  if (EFI_ERROR (mRegistrationStatus)) {
    return mRegistrationStatus;
  }

  mExit.Notify  = Notify;
  mExit.Context = (VOID *)Context;
  *Event        = &mExit;
  return EFI_SUCCESS;
}

STATIC EFI_BOOT_SERVICES  mServices = { .CreateEventEx = CreateEventEx };
EFI_BOOT_SERVICES         *gBS      = &mServices;

EFI_STATUS
EFIAPI
EfiCreateEventLegacyBootEx (
  IN   EFI_TPL           Tpl,
  IN   EFI_EVENT_NOTIFY  Notify,
  IN   VOID              *Context,
  OUT  EFI_EVENT         *Event
  )
{
  mLegacy.Notify  = Notify;
  mLegacy.Context = Context;
  *Event          = &mLegacy;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
Respond (
  IN OUT  SMM_VARIABLE_COMMUNICATE_HEADER  *Message
  )
{
  mAttempts++;
  assert (Message->Function == SMM_VARIABLE_FUNCTION_EXIT_BOOT_SERVICE);
  assert (Message->ReturnStatus == EFI_DEVICE_ERROR);
  if (mCase == TransportError) {
    // A transport error must take precedence over a stale success.
    Message->ReturnStatus = EFI_SUCCESS;
    return EFI_ACCESS_DENIED;
  }

  mDispatches++;
  if (mCase != NoReply) {
    Message->ReturnStatus = (mCase == PhaseError) ? EFI_WRITE_PROTECTED : EFI_SUCCESS;
  }

  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
Communicate2 (
  IN      CONST EFI_MM_COMMUNICATION2_PROTOCOL  *This,
  IN OUT  VOID                                  *Physical,
  IN OUT  VOID                                  *Virtual,
  IN OUT  UINTN                                 *Size
  )
{
  EFI_MM_COMMUNICATE_HEADER  *Header = Virtual;

  assert ((mMmCommunication3 == NULL) && (Virtual == mBuffer) && (Physical == Virtual));
  assert (*Size == SMM_COMMUNICATE_HEADER_SIZE + SMM_VARIABLE_COMMUNICATE_HEADER_SIZE);
  assert (memcmp (&Header->HeaderGuid, &gEfiSmmVariableProtocolGuid, sizeof (EFI_GUID)) == 0);
  assert (Header->MessageLength == SMM_VARIABLE_COMMUNICATE_HEADER_SIZE);
  return Respond ((VOID *)Header->Data);
}

STATIC
EFI_STATUS
EFIAPI
Communicate3 (
  IN      CONST EFI_MM_COMMUNICATION3_PROTOCOL  *This,
  IN OUT  VOID                                  *Physical,
  IN OUT  VOID                                  *Virtual
  )
{
  EFI_MM_COMMUNICATE_HEADER_V3  *Header = Virtual;

  assert ((Virtual == mBuffer) && (Physical == Virtual));
  assert (memcmp (&Header->HeaderGuid, &gEfiMmCommunicateHeaderV3Guid, sizeof (EFI_GUID)) == 0);
  assert ((Header->BufferSize == sizeof (mBuffer)) && (Header->Reserved == 0));
  assert (memcmp (&Header->MessageGuid, &gEfiSmmVariableProtocolGuid, sizeof (EFI_GUID)) == 0);
  assert (Header->MessageSize == SMM_VARIABLE_COMMUNICATE_HEADER_SIZE);
  return Respond ((VOID *)Header->MessageData);
}

STATIC
VOID
RegisterEvents (
  IN  EFI_STATUS  Status
  )
{
  EFI_STATUS  Result;

  mExit.Notify        = NULL;
  mLegacy.Notify      = NULL;
  mRegistrationStatus = Status;
  PrepareConsole ();

  // Each simulated boot starts with an empty driver cache.
  mExitConsole = NULL;
  mLookups     = 0;
  mDiscovering = TRUE;
  if (setjmp (mHalt) == 0) {
    Result = VariableSmmRuntimeInitialize (NULL, NULL);
    assert (Result == EFI_SUCCESS);
    assert (!mRequired || !EFI_ERROR (Status));
    assert ((mExit.Notify != NULL) == !EFI_ERROR (Status));
    assert (mLegacy.Notify != NULL);
    assert (memcmp (&mConsole, &mExpected, sizeof (mConsole)) == 0);
  } else {
    assert (mRequired && EFI_ERROR (Status) && (mLegacy.Notify == NULL));
    CheckDiagnostic ("registration", Status);
  }
}

STATIC
VOID
Signal (
  IN  TEST_EVENT  *Event,
  IN  TEST_CASE   Case
  )
{
  STATIC CONST EFI_STATUS  FailureStatus[] = {
    [TransportError] = EFI_ACCESS_DENIED,
    [PhaseError]     = EFI_WRITE_PROTECTED,
    [NoReply]        = EFI_DEVICE_ERROR,
    [ShortBuffer]    = EFI_INVALID_PARAMETER,
    [MissingBuffer]  = EFI_NOT_READY
  };
  CONST UINTN              ReplyLength = sizeof ("Variable ExitBootServices notification failed: 0x\r\n") - 1 + 2 * sizeof (EFI_STATUS);
  UINTN                    HeaderSize;
  BOOLEAN                  ExpectHalt;

  mCase       = Case;
  mAttempts   = 0;
  mDispatches = 0;

  // Other writers may have advanced the cursor since registration.
  memset (mConsole.Body, 0xA5, sizeof (mConsole.Body));
  mConsole.Header.cursor = BIT29 | 7;
  if (mStorage == InvalidCursor) {
    mConsole.Header.cursor = mConsole.Header.size;
  } else if (Case == TransportError) {
    mConsole.Header.cursor = BIT29 | (sizeof (mConsole.Body) - 1);
  } else if (Case == NoReply) {
    // End exactly at the last byte, including the full-width EFI status.
    mConsole.Header.cursor = BIT29 | (sizeof (mConsole.Body) - ReplyLength);
  }

  mExpected = mConsole;
  memset (mBuffer, 0xA5, sizeof (mBuffer));
  mVariableBuffer         = (Case == MissingBuffer) ? NULL : mBuffer;
  mVariableBufferPhysical = mVariableBuffer;
  mVariableBufferSize     = sizeof (mBuffer);
  if (Case == ShortBuffer) {
    HeaderSize          = (mMmCommunication3 != NULL) ? SMM_COMMUNICATE_HEADER_SIZE_V3 : SMM_COMMUNICATE_HEADER_SIZE;
    mVariableBufferSize = HeaderSize + SMM_VARIABLE_COMMUNICATE_HEADER_SIZE - 1;
  }

  ExpectHalt = mRequired && (Event == &mExit) && (Case != Success);
  if (setjmp (mHalt) == 0) {
    Event->Notify (Event, Event->Context);
    assert (!ExpectHalt);
    assert (memcmp (&mConsole, &mExpected, sizeof (mConsole)) == 0);
  } else {
    assert (ExpectHalt);
    CheckDiagnostic ("notification", FailureStatus[Case]);
  }

  assert (mAttempts == ((Case != ShortBuffer) && (Case != MissingBuffer)));
  assert (mDispatches == ((mAttempts != 0) && (Case != TransportError)));
}

int
main (
  void
  )
{
  STATIC EFI_MM_COMMUNICATION2_PROTOCOL  Mm2 = { Communicate2 };
  STATIC EFI_MM_COMMUNICATION3_PROTOCOL  Mm3 = { Communicate3 };
  BOOLEAN                                UseMm3;
  TEST_CASE                              Case;

  mMmCommunication2 = &Mm2;
  for (mStorage = NoConsole; mStorage <= LegacyReference; mStorage++) {
    for (mRequired = FALSE; mRequired <= TRUE; mRequired++) {
      RegisterEvents (EFI_OUT_OF_RESOURCES);
      RegisterEvents (EFI_SUCCESS);
      for (UseMm3 = FALSE; UseMm3 <= TRUE; UseMm3++) {
        mMmCommunication3 = UseMm3 ? &Mm3 : NULL;
        for (Case = Success; Case <= MissingBuffer; Case++) {
          Signal (&mExit, Case);
          Signal (&mLegacy, Case);
        }
      }
    }
  }

  puts ("MM2 and MM3 variable notifications passed for required and optional exit and legacy boot");
  puts ("Required failures halted with exact diagnostics in usable CBMEM and no writes to unavailable storage");
  return 0;
}
