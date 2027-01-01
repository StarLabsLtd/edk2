/** @file
  Host test for runtime variables, through ASS and without it.

  Copyright (c) 2026, Star Labs Systems. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#undef NULL
#include <PiDxe.h>

// The firmware build declares this GUID in AutoGen.h.
extern EFI_GUID  gVarCheckPolicyLibMmiHandlerGuid;

#include "CorebootMmCommunicationDxe.c"
#include "RuntimeStore.c"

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
  return memmove (Destination, Source, Length);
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

VOID *
EFIAPI
AllocatePool (
  UINTN  Size
  )
{
  return malloc (Size);
}

BOOLEAN
EFIAPI
IsListEmpty (
  CONST LIST_ENTRY  *List
  )
{
  return List->ForwardLink == List;
}

LIST_ENTRY *
EFIAPI
InsertTailList (
  LIST_ENTRY  *List,
  LIST_ENTRY  *Entry
  )
{
  Entry->ForwardLink             = List;
  Entry->BackLink                = List->BackLink;
  Entry->BackLink->ForwardLink   = Entry;
  List->BackLink                 = Entry;
  return List;
}

//
// Library stand-ins for the runtime store.
//
EFI_GUID  gEfiGlobalVariableGuid                     = EFI_GLOBAL_VARIABLE;
EFI_GUID  gEfiImageSecurityDatabaseGuid              = EFI_IMAGE_SECURITY_DATABASE_GUID;
EFI_GUID  gEfiCustomModeEnableGuid                   = { 1 };
EFI_GUID  gEfiSecureBootEnableDisableGuid            = { 2 };
EFI_GUID  gEfiMemoryOverwriteControlDataGuid         = { 3 };
EFI_GUID  gEfiMemoryOverwriteRequestControlLockGuid  = { 4 };

VOID *
EFIAPI
ZeroMem (
  VOID   *Buffer,
  UINTN  Length
  )
{
  return memset (Buffer, 0, Length);
}

INTN
EFIAPI
CompareMem (
  CONST VOID  *First,
  CONST VOID  *Second,
  UINTN       Length
  )
{
  return memcmp (First, Second, Length);
}

BOOLEAN
EFIAPI
CompareGuid (
  CONST GUID  *First,
  CONST GUID  *Second
  )
{
  return memcmp (First, Second, sizeof (*First)) == 0;
}

UINTN
EFIAPI
StrnSizeS (
  CONST CHAR16  *String,
  UINTN         MaxSize
  )
{
  UINTN  Length;

  for (Length = 0; (Length < MaxSize) && (String[Length] != 0); Length++) {
  }

  return (Length + 1) * sizeof (CHAR16);
}

UINTN
EFIAPI
StrSize (
  CONST CHAR16  *String
  )
{
  return StrnSizeS (String, 0x10000);
}

INTN
EFIAPI
StrCmp (
  CONST CHAR16  *First,
  CONST CHAR16  *Second
  )
{
  for ( ; (*First != 0) && (*First == *Second); First++, Second++) {
  }

  return *First - *Second;
}

BOOLEAN
EFIAPI
DebugPrintEnabled (
  VOID
  )
{
  return FALSE;
}

BOOLEAN
EFIAPI
DebugPrintLevelEnabled (
  CONST UINTN  ErrorLevel
  )
{
  return FALSE;
}

VOID
EFIAPI
DebugPrint (
  UINTN        ErrorLevel,
  CONST CHAR8  *Format,
  ...
  )
{
}

LIST_ENTRY *
EFIAPI
RemoveEntryList (
  CONST LIST_ENTRY  *Entry
  )
{
  Entry->ForwardLink->BackLink = Entry->BackLink;
  Entry->BackLink->ForwardLink = Entry->ForwardLink;
  return Entry->ForwardLink;
}

VOID
EFIAPI
FreePool (
  VOID  *Buffer
  )
{
  free (Buffer);
}

VOID ***
EFIAPI
VarCheckLibInitializeAtEndOfDxe (
  IN OUT UINTN  *AddressPointerCount
  )
{
  return NULL;
}

VOID
EFIAPI
CpuPause (
  VOID
  )
{
}

EFI_STATUS
EFIAPI
VarCheckLibSetVariableCheck (
  CHAR16                    *VariableName,
  EFI_GUID                  *VendorGuid,
  UINT32                    Attributes,
  UINTN                     DataSize,
  VOID                      *Data,
  VAR_CHECK_REQUEST_SOURCE  RequestSource
  )
{
  assert (RequestSource == VarCheckFromUntrusted);
  return (StrCmp (VariableName, L"Refused") == 0) ? EFI_INVALID_PARAMETER : EFI_SUCCESS;
}

//
// A SPI controller with its flash. A write that is not one whole cycle, or that
// leaves the window or crosses a page, stops the test.
//
#define TEST_BAR     0xFE010000
#define TEST_WINDOW  0x6C0000
#define TEST_SIZE    0xC000

STATIC UINT8   mFlash[TEST_SIZE];
STATIC UINT32  mHsfsts;
STATIC UINT32  mFaddr;
STATIC UINT8   mFdata[64];
STATIC UINTN   mBusy;
STATIC UINTN   mCycles;
STATIC UINTN   mLoseResult;   // Clear the result of this many cycles, like an SMI.
STATIC UINTN   mDropWrites;   // Ignore this many write cycles.
STATIC UINTN   mPowerOff;     // Ignore every write cycle once this many ran.

UINT32
EFIAPI
MmioRead32 (
  UINTN  Address
  )
{
  UINT32  Value;

  if (Address == TEST_BAR + 0x04) {
    if ((mBusy != 0) && (--mBusy == 0)) {
      mHsfsts &= ~(UINT32)BIT5;
      if (mLoseResult != 0) {
        mLoseResult--;
        memset (mFdata, 0xEE, sizeof (mFdata));
      } else {
        mHsfsts |= BIT0;
      }
    }

    return mHsfsts;
  }

  assert ((Address >= TEST_BAR + 0x10) && (Address <= TEST_BAR + 0x4C) && ((Address & 3) == 0));
  memcpy (&Value, mFdata + Address - TEST_BAR - 0x10, sizeof (Value));
  return Value;
}

UINT32
EFIAPI
MmioWrite32 (
  UINTN   Address,
  UINT32  Value
  )
{
  UINT32  Size;
  UINT32  Index;

  assert (mBusy == 0);
  if (Address == TEST_BAR + 0x08) {
    mFaddr = Value;
  } else if (Address == TEST_BAR + 0x04) {
    mHsfsts &= ~(Value & 0x1FF);
    Size     = ((Value >> 24) & 0x3F) + 1;
    assert ((Value & BIT16) != 0);
    assert ((mFaddr >= TEST_WINDOW) && (mFaddr + Size <= TEST_WINDOW + TEST_SIZE));
    assert (mFaddr / 256 == (mFaddr + Size - 1) / 256);
    mCycles++;
    if (((Value >> 17) & 0xF) == 0) {
      memcpy (mFdata, mFlash + mFaddr - TEST_WINDOW, Size);
    } else {
      assert (((Value >> 17) & 0xF) == 2);
      if (mDropWrites != 0) {
        mDropWrites--;
      } else if (mPowerOff != 0) {
        mPowerOff--;
        for (Index = 0; Index < Size; Index++) {
          mFlash[mFaddr - TEST_WINDOW + Index] &= mFdata[Index];
        }
      }
    }

    mHsfsts |= BIT5;
    mBusy    = 3;
  } else {
    assert ((Address >= TEST_BAR + 0x10) && (Address <= TEST_BAR + 0x4C) && ((Address & 3) == 0));
    memcpy (mFdata + Address - TEST_BAR - 0x10, &Value, sizeof (Value));
  }

  return Value;
}

//
// ASS with a fixed list of variables.
//
STATIC CONST struct {
  EFI_GUID    Guid;
  CHAR16      *Name;
  UINT32      Attributes;
  UINT8       Data;
} mAssVariables[] = {
  { { 9 }, L"First",  NV_BS_RT,        0x11 },
  { { 9 }, L"Hidden", BOOT_ATTRIBUTES, 0x22 },
  { { 9 }, L"Second", NV_BS_RT,        0x33 },
  { { 9 }, L"Volatile", EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS, 0x44 },
  { { 3 }, MEMORY_OVERWRITE_REQUEST_VARIABLE_NAME, NV_BS_RT, 0 },
  { { 4 }, MEMORY_OVERWRITE_REQUEST_CONTROL_LOCK_NAME, NV_BS_RT, 0 },
  { { 9 }, L"Locked", NV_BS_RT,        0x55 },
};

STATIC BOOLEAN  mFakeAss;
STATIC UINT32   mAssPhase;
STATIC BOOLEAN  mAssRefusesClose;
STATIC UINTN    mAssRefusesLocks;

STATIC
UINT32
FakeAss (
  VOID
  )
{
  COREBOOT_ASS_NEXT_NAME  *Next;
  COREBOOT_ASS_VARIABLE   *Variable;
  UINTN                   Index;
  UINT32                  Phase;

  Next     = (VOID *)mMailbox->Data;
  Variable = (VOID *)mMailbox->Data;
  mSubmissions++;
  if (mAssPhase == COREBOOT_ASS_PHASE_CLOSED) {
    mMailbox->Size = 0;
    return (UINT32)(EFI_WRITE_PROTECTED & 0xFF) | BIT31;
  }

  switch (mMailbox->Command) {
    case COREBOOT_ASS_SET_PHASE:
      memcpy (&Phase, mMailbox->Data, sizeof (Phase));
      mMailbox->Size = 0;
      assert (Phase == mAssPhase + 1);
      if ((Phase == COREBOOT_ASS_PHASE_CLOSED) && mAssRefusesClose) {
        return (UINT32)(EFI_WRITE_PROTECTED & 0xFF) | BIT31;
      }

      if (Phase == COREBOOT_ASS_PHASE_RUNTIME) {
        mHsfsts |= BIT15;
      }

      mAssPhase = Phase;
      return 0;
    case COREBOOT_ASS_ADD_POLICY:
      mMailbox->Size = 0;
      if (mAssRefusesLocks != 0) {
        mAssRefusesLocks--;
        return (UINT32)(EFI_OUT_OF_RESOURCES & 0xFF) | BIT31;
      }

      return 0;
    case COREBOOT_ASS_GET_NEXT_NAME:
      assert (mAssPhase == COREBOOT_ASS_PHASE_READY_TO_BOOT);
      Index = 0;
      if (*(CHAR16 *)Next->Name != 0) {
        while ((StrCmp (mAssVariables[Index].Name, (CHAR16 *)Next->Name) != 0) ||
               !CompareGuid (&mAssVariables[Index].Guid, &Next->Guid))
        {
          Index++;
          assert (Index < ARRAY_SIZE (mAssVariables));
        }

        Index++;
      }

      if (Index == ARRAY_SIZE (mAssVariables)) {
        mMailbox->Size = 0;
        return (UINT32)(EFI_NOT_FOUND & 0xFF) | BIT31;
      }

      CopyGuid (&Next->Guid, &mAssVariables[Index].Guid);
      Next->NameSize = (UINT32)StrSize (mAssVariables[Index].Name);
      memcpy (Next->Name, mAssVariables[Index].Name, Next->NameSize);
      mMailbox->Size = sizeof (*Next) + Next->NameSize;
      return 0;
    case COREBOOT_ASS_GET_VARIABLE:
      for (Index = 0; StrCmp (mAssVariables[Index].Name, (CHAR16 *)Variable->Name) != 0; Index++) {
      }

      assert (CompareGuid (&mAssVariables[Index].Guid, &Variable->Guid));
      Variable->Attributes                = mAssVariables[Index].Attributes;
      Variable->DataSize                  = 1;
      Variable->Name[Variable->NameSize]  = mAssVariables[Index].Data;
      mMailbox->Size                      = VariableSize (Variable);
      return 0;
    default:
      assert (FALSE);
      return 0;
  }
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
  if (mFakeAss) {
    return FakeAss ();
  }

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

STATIC UINT64  mStore[SIZE_128KB / sizeof (UINT64)];
STATIC VOID    **mNoPointers[1];

/**
  Boot to the runtime phase with a new window.
**/
STATIC
VOID
StartRuntime (
  VOID
  )
{
  STATIC CONST WINDOW_HEADER  Header = { WINDOW_MAGIC, MAX_UINT32 };
  STATIC CONST EFI_GUID       Guid   = { 9 };

  memset (mFlash, 0xFF, sizeof (mFlash));
  memcpy (mFlash, &Header, sizeof (Header));
  mHsfsts        = 0;
  mBusy          = 0;
  mLoseResult    = 0;
  mDropWrites    = 0;
  mPowerOff      = MAX_UINT32;
  mSpiBar        = TEST_BAR;
  mSpiMapped     = TRUE;
  mWindow        = TEST_WINDOW;
  mWindowSize    = TEST_SIZE;
  mBuffer        = (UINT8 *)mStore;
  mBufferSize    = sizeof (mStore);
  mLocksEnd      = 0;
  mUsed          = 0;
  mCheckPointers = mNoPointers;
  mFakeAss       = TRUE;
  mAssPhase      = COREBOOT_ASS_PHASE_READY_TO_BOOT;
  mRuntimeStore  = FALSE;
  mRuntimePhase  = FALSE;
  mEndOfDxe      = TRUE;
  mRuntime       = FALSE;
  RuntimeStoreAddLock (&Guid, L"Lock##", 14);
  assert (ExitBootServices () == EFI_SUCCESS);
  mRuntime = TRUE;
}

STATIC
EFI_STATUS
Set (
  UINT32      Vendor,
  CHAR16      *Name,
  UINT32      Attributes,
  CONST VOID  *Data,
  UINTN       DataSize
  )
{
  EFI_GUID  Guid = { Vendor };

  return RuntimeStoreSet (&Guid, Name, StrSize (Name), Attributes, Data, DataSize);
}

/**
  Check the value of a variable, or that there is none.
**/
STATIC
BOOLEAN
Holds (
  CHAR16      *Name,
  CONST VOID  *Data,
  UINTN       DataSize
  )
{
  EFI_GUID    Guid = { 9 };
  UINT8       Value[1024];
  UINT32      Attributes;
  UINTN       Size;
  EFI_STATUS  Status;

  Size   = sizeof (Value);
  Status = RuntimeStoreGet (&Guid, Name, StrSize (Name), &Attributes, &Size, Value);
  if (Data == NULL) {
    return Status == EFI_NOT_FOUND;
  }

  return (Status == EFI_SUCCESS) && (Size == DataSize) && (memcmp (Value, Data, DataSize) == 0);
}

/**
  Read record Index from the flash, the way coreboot does.
**/
STATIC
COREBOOT_ASS_VARIABLE *
Recorded (
  UINTN  Index
  )
{
  WINDOW_RECORD  Record;

  memcpy (&Record, mFlash + sizeof (WINDOW_HEADER) + Index * sizeof (Record), sizeof (Record));
  if ((Record.Commit != 0) || (Record.HeaderCrc != Crc32 (&Record, 12)) ||
      (Record.Crc != Crc32 (mFlash + Record.Offset, Record.Size)))
  {
    return NULL;
  }

  return (VOID *)(mFlash + Record.Offset);
}

STATIC
VOID
TestTakeover (
  VOID
  )
{
  STATIC CHAR16 *CONST  Visible[] = {
    L"First", L"Second", L"Volatile", MEMORY_OVERWRITE_REQUEST_VARIABLE_NAME,
    MEMORY_OVERWRITE_REQUEST_CONTROL_LOCK_NAME, L"Locked"
  };
  EFI_GUID  Guid;
  CHAR16    Name[64];
  UINTN     NameSize;
  UINTN     Index;
  UINT8     Value;

  StartRuntime ();
  assert (mRuntimeStore && (mAssPhase == COREBOOT_ASS_PHASE_CLOSED));
  mSubmissions = 0;
  Value        = 0x33;
  assert (Holds (L"Second", &Value, 1));
  assert (Holds (L"Hidden", NULL, 0));

  Name[0] = 0;
  for (Index = 0; Index < ARRAY_SIZE (Visible); Index++) {
    NameSize = sizeof (Name);
    assert (RuntimeStoreGetNext (&Guid, Name, &NameSize) == EFI_SUCCESS);
    assert ((StrCmp (Name, Visible[Index]) == 0) && (NameSize == StrSize (Name)));
  }

  NameSize = sizeof (Name);
  assert (RuntimeStoreGetNext (&Guid, Name, &NameSize) == EFI_NOT_FOUND);
  memcpy (Name, L"Hidden", sizeof (L"Hidden"));
  assert (RuntimeStoreGetNext (&Guid, Name, &NameSize) == EFI_INVALID_PARAMETER);
  assert (mSubmissions == 0);
  mRuntime     = FALSE;
  mAssPhase    = 0;

  // Any problem leaves the variables with ASS.
  mAssRefusesClose = TRUE;
  StartRuntime ();
  assert (!mRuntimeStore && (mAssPhase == COREBOOT_ASS_PHASE_RUNTIME));
  mAssRefusesClose = FALSE;
  mRuntime         = FALSE;
  mRuntimePhase    = FALSE;
  mAssPhase        = COREBOOT_ASS_PHASE_READY_TO_BOOT;
  mBufferSize      = 200;
  assert (ExitBootServices () == EFI_SUCCESS);
  assert (!mRuntimeStore && (mAssPhase == COREBOOT_ASS_PHASE_RUNTIME));
  mBufferSize   = sizeof (mStore);
  mAssPhase     = COREBOOT_ASS_PHASE_READY_TO_BOOT;
  mRuntimePhase = FALSE;
  mFlash[4]     = 0xFE;
  assert (ExitBootServices () == EFI_SUCCESS);
  assert (!mRuntimeStore && (mAssPhase == COREBOOT_ASS_PHASE_RUNTIME));
  printf ("PASS taking the variables over\n");
}

/**
  ASS refuses a lock that this driver has already promised.
**/
STATIC
VOID
TestRefusedLock (
  VOID
  )
{
  STATIC CONST EFI_GUID  Guid = { 9 };
  UINT8                  Value;

  // It holds at runtime even if ASS never takes it.
  Value = 0x44;
  assert (HoldLock (&mReadyToBootLocks, &Guid, L"Refused", sizeof (L"Refused")) == EFI_SUCCESS);
  mPendingLocksAdded = FALSE;
  mAssRefusesLocks   = MAX_UINT32;
  StartRuntime ();
  assert (mRuntimeStore && !IsListEmpty (&mReadyToBootLocks));
  assert (Set (9, L"Refused", NV_BS_RT, &Value, 1) == EFI_WRITE_PROTECTED);
  assert (Set (9, L"Other", NV_BS_RT, &Value, 1) == EFI_SUCCESS);

  // ASS takes it after the copy: ASS keeps the variables.
  mPendingLocksAdded = FALSE;
  mAssRefusesLocks   = 0;
  StartRuntime ();
  assert (!mRuntimeStore && IsListEmpty (&mReadyToBootLocks));
  mRuntime  = FALSE;
  mAssPhase = 0;
  printf ("PASS a lock that ASS refuses\n");
}

STATIC
VOID
TestSet (
  VOID
  )
{
  COREBOOT_ASS_VARIABLE  *Record;
  UINT8                  Long[300];
  UINTN                  Index;

  StartRuntime ();
  mSubmissions = 0;
  for (Index = 0; Index < sizeof (Long); Index++) {
    Long[Index] = (UINT8)(Index * 7);
  }

  assert (Set (9, L"New", NV_BS_RT, Long, 253) == EFI_SUCCESS);
  assert (Holds (L"New", Long, 253));
  Record = Recorded (0);
  assert ((Record != NULL) && (Record->Attributes == NV_BS_RT) && (Record->DataSize == 253));
  assert (memcmp (Record->Name + Record->NameSize, Long, 253) == 0);

  assert (Set (9, L"New", NV_BS_RT | EFI_VARIABLE_APPEND_WRITE, Long + 253, 47) == EFI_SUCCESS);
  assert (Holds (L"New", Long, 300));
  Record = Recorded (1);
  assert ((Record != NULL) && (Record->Attributes == NV_BS_RT) && (Record->DataSize == 300));

  // Nothing to change, so nothing to write.
  mCycles = 0;
  assert (Set (9, L"New", NV_BS_RT, Long, 300) == EFI_SUCCESS);
  assert (Set (9, L"New", NV_BS_RT | EFI_VARIABLE_APPEND_WRITE, Long, 0) == EFI_SUCCESS);
  assert (mCycles == 0);

  assert (Set (9, L"First", 0, NULL, 0) == EFI_SUCCESS);
  assert (Holds (L"First", NULL, 0) && Holds (L"New", Long, 300));
  Record = Recorded (2);
  assert ((Record != NULL) && (Record->Attributes == 0) && (Record->DataSize == 0));
  assert (Set (9, L"New", NV_BS_RT, NULL, 0) == EFI_SUCCESS);
  assert (Holds (L"New", NULL, 0) && (Recorded (3) != NULL));

  mCycles = 0;
  assert (Set (9, L"New", 0, NULL, 0) == EFI_NOT_FOUND);
  assert (Set (9, L"Lock5a", NV_BS_RT, Long, 1) == EFI_WRITE_PROTECTED);
  assert (Set (9, L"Hidden", NV_BS_RT, Long, 1) == EFI_WRITE_PROTECTED);
  assert (Set (9, L"Volatile", EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS, Long, 1) == EFI_WRITE_PROTECTED);
  assert (Set (9, L"Second", BOOT_ATTRIBUTES, Long, 1) == EFI_INVALID_PARAMETER);
  assert (Set (9, L"New", EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS, Long, 1) == EFI_INVALID_PARAMETER);
  assert (Set (9, L"New", NV_BS_RT | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS, Long, 1) == EFI_UNSUPPORTED);
  assert (Set (9, L"Refused", NV_BS_RT, Long, 1) == EFI_INVALID_PARAMETER);
  assert (Set (1, L"CustomMode", NV_BS_RT, Long, 1) == EFI_SECURITY_VIOLATION);
  assert (RuntimeStoreSet (&gEfiImageSecurityDatabaseGuid, L"dbx", 8, NV_BS_RT, Long, 1) == EFI_SECURITY_VIOLATION);
  assert (RuntimeStoreSet (&gEfiGlobalVariableGuid, L"PK", 6, 0, NULL, 0) == EFI_SECURITY_VIOLATION);
  assert ((mCycles == 0) && (mSubmissions == 0));
  printf ("PASS runtime SET without SMM\n");
}

STATIC
VOID
TestMor (
  VOID
  )
{
  CHAR16 *CONST  Mor     = MEMORY_OVERWRITE_REQUEST_VARIABLE_NAME;
  CHAR16 *CONST  Lock    = MEMORY_OVERWRITE_REQUEST_CONTROL_LOCK_NAME;
  CONST UINT8    Key[]   = "12345678";
  CONST UINT8    Wrong[] = "12345679";
  CONST UINT8    One     = 1;
  CONST UINT8    Two     = 2;
  CONST UINT8    Three   = 3;

  StartRuntime ();
  assert (Set (3, Mor, NV_BS_RT, &One, 1) == EFI_SUCCESS);
  assert (Set (3, Mor, NV_BS_RT, &Two, 1) == EFI_ACCESS_DENIED);
  assert (Set (3, Mor, NV_BS_RT, Key, 2) == EFI_INVALID_PARAMETER);
  assert (Set (4, Lock, 0, NULL, 0) == EFI_WRITE_PROTECTED);
  assert (Set (4, Lock, NV_BS_RT, &Two, 1) == EFI_INVALID_PARAMETER);
  assert (Set (4, Lock, NV_BS_RT, Key, 8) == EFI_SUCCESS);
  assert (Set (3, Mor, NV_BS_RT, &One, 1) == EFI_ACCESS_DENIED);
  assert (Set (4, Lock, NV_BS_RT, &One, 1) == EFI_ACCESS_DENIED);
  assert (Set (4, Lock, NV_BS_RT, Key, 8) == EFI_SUCCESS);
  assert (Set (3, Mor, NV_BS_RT, &Three, 1) == EFI_SUCCESS);
  assert (Set (4, Lock, NV_BS_RT, Key, 8) == EFI_SUCCESS);
  assert (Set (4, Lock, NV_BS_RT, Wrong, 8) == EFI_ACCESS_DENIED);
  assert (Set (4, Lock, NV_BS_RT, Key, 8) == EFI_ACCESS_DENIED);
  assert (mWindowIndex == 2);
  printf ("PASS memory overwrite request\n");
}

STATIC
VOID
TestFaults (
  VOID
  )
{
  CONST UINT8  Old = 0x33;
  UINT8        Data[1000];
  UINT64       Maximum;
  UINT64       Remaining;
  UINT64       Largest;
  UINTN        Writes;
  UINTN        Count;

  // A disturbed cycle is run again.
  memset (Data, 0x5A, sizeof (Data));
  StartRuntime ();
  mLoseResult = 5;
  assert (Set (9, L"Second", NV_BS_RT, Data, sizeof (Data)) == EFI_SUCCESS);
  mDropWrites = 2;
  assert (Set (9, L"First", NV_BS_RT, Data, sizeof (Data)) == EFI_SUCCESS);
  assert ((Recorded (0) != NULL) && (Recorded (1) != NULL));

  // A write that never works closes the window. The value stays.
  StartRuntime ();
  mDropWrites = MAX_UINT32;
  assert (Set (9, L"Second", NV_BS_RT, Data, sizeof (Data)) == EFI_DEVICE_ERROR);
  mDropWrites = 0;
  assert (Set (9, L"Second", NV_BS_RT, Data, sizeof (Data)) == EFI_WRITE_PROTECTED);
  assert (Holds (L"Second", &Old, 1) && (Recorded (0) == NULL));

  // Nobody knows what the next boot will find, so nothing counts as done.
  assert (Set (9, L"Second", NV_BS_RT, &Old, 1) == EFI_WRITE_PROTECTED);
  assert (Set (9, L"Missing", 0, NULL, 0) == EFI_DEVICE_ERROR);

  // Power that fails after any write leaves all of the change or none of it.
  for (Writes = 1; ; Writes++) {
    StartRuntime ();
    mPowerOff = Writes;
    if (Set (9, L"Second", NV_BS_RT, Data, sizeof (Data)) == EFI_SUCCESS) {
      break;
    }

    assert (Recorded (0) == NULL);
  }

  assert ((Recorded (0) != NULL) && (Writes >= 4));

  // A controller that vanished, or that coreboot did not lock, is an error.
  StartRuntime ();
  mHsfsts = MAX_UINT32;
  assert (Set (9, L"Second", NV_BS_RT, Data, 1) == EFI_DEVICE_ERROR);
  StartRuntime ();
  mHsfsts = 0;
  assert (Set (9, L"Second", NV_BS_RT, Data, 1) == EFI_DEVICE_ERROR);

  // Fill the window. Every accepted change must be there, and the size that the
  // query reports must fit.
  for (Largest = 0; Largest <= 1; Largest++) {
    StartRuntime ();
    for (Count = 0; ; Count++) {
      Data[0] = (UINT8)Count;
      if (Set (9, L"Second", NV_BS_RT, Data, (Largest == 0) ? sizeof (Data) : 1) != EFI_SUCCESS) {
        break;
      }

      assert (Recorded (Count) != NULL);
    }

    assert (Count == mWindowIndex);
    if (Largest == 0) {
      // The next one would not fit, even with the space for its slot.
      assert ((Count + 1) * (sizeof (COREBOOT_ASS_VARIABLE) + sizeof (L"Second") + sizeof (Data) + 2) > TEST_SIZE - SIZE_4KB);
    } else {
      assert (Count == 204);
    }

    assert (Holds (L"First", "\x11", 1));
  }

  StartRuntime ();
  assert (RuntimeStoreQuery (NV_BS_RT, &Maximum, &Remaining, &Largest) == EFI_SUCCESS);
  assert ((Maximum == TEST_SIZE) && (Remaining == TEST_SIZE - SIZE_4KB + 32) && (Largest == Remaining - 60));
  printf ("PASS flash faults and a full window\n");
}

int
main (int argc, char **argv)
{
  int   Result;
  FILE  *File;

  mMailbox = (VOID *)mTestMailbox;
  Result   = CheckSet ("boot-only SET before exit", BOOT_ATTRIBUTES, sizeof (mData), EFI_SUCCESS);
  mRuntime = TRUE;
  Result  |= CheckSet ("boot-only SET after exit", BOOT_ATTRIBUTES, sizeof (mData), EFI_INVALID_PARAMETER);
  Result  |= CheckSet ("runtime-eligible SET", BOOT_ATTRIBUTES | EFI_VARIABLE_RUNTIME_ACCESS, sizeof (mData), EFI_SUCCESS);
  Result  |= CheckSet ("zero-attribute deletion", 0, 0, EFI_SUCCESS);

  // The check value of CRC-32/MPEG-2 with a zero start, as in coreboot.
  assert (Crc32 ("123456789", 9) == 0x89A1897F);
  TestTakeover ();
  TestRefusedLock ();
  TestMor ();
  TestFaults ();
  TestSet ();

  // With a file name, leave the window there to try it with coreboot.
  if (argc > 1) {
    File = fopen (argv[1], "wb");
    assert (File != NULL);
    assert (fwrite (mFlash, sizeof (mFlash), 1, File) == 1);
    fclose (File);
  }

  return Result;
}
