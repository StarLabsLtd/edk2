/** @file
  Answer the variable driver's MM messages from coreboot's ASS mailbox.

  coreboot's Authorised Store Service (ASS) owns the variable store. It takes one
  request at a time from a mailbox in reserved memory and knows nothing about
  the MM communication structures, so each message is translated here.

  Copyright (c) 2026, Star Labs Systems. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <PiDxe.h>

#include <Coreboot.h>
#include <Guid/EventGroup.h>
#include <Guid/SmmVariableCommon.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/BlParseLib.h>
#include <Library/DebugLib.h>
#include <Library/DxeServicesTableLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/UefiLib.h>
#include <Library/UefiRuntimeLib.h>
#include <Protocol/CorebootAssMailbox.h>
#include <Protocol/MmCommunication.h>
#include <Protocol/MmCommunication2.h>
#include <Protocol/SmmVariable.h>
#include <Protocol/VariablePolicy.h>

#include <Guid/VarCheckPolicyMmi.h>

#include "RuntimeStore.h"

#define CB_TAG_EFI_VARIABLE_SERVICE  0x004c
#define CB_TAG_EFI_VARIABLE_WINDOW   0x004d

#define SMI_TRIES  8

struct cb_efi_variable_service {
  UINT32    tag;
  UINT32    size;
  UINT16    revision;
  UINT8     apm_command;
  UINT8     unused;
  UINT64    mailbox;
  UINT32    mailbox_size;
} __attribute__ ((packed));

STATIC_ASSERT (OFFSET_OF (struct cb_efi_variable_service, mailbox) == 12, "Coreboot table ABI");
STATIC_ASSERT (sizeof (struct cb_efi_variable_service) == 24, "Coreboot table ABI");

//
// The flash window that takes changes at runtime. coreboot leaves this out if
// the rest of the flash is not locked.
//
struct cb_efi_variable_window {
  UINT32    tag;
  UINT32    size;
  UINT64    spi_bar;
  UINT32    offset;
  UINT32    window_size;
} __attribute__ ((packed));

STATIC_ASSERT (sizeof (struct cb_efi_variable_window) == 24, "Coreboot table ABI");

STATIC COREBOOT_ASS_MAILBOX  *mMailbox;
STATIC UINT8                 mApmCommand;
STATIC EFI_LOCK              mMailboxLock = EFI_INITIALIZE_LOCK_VARIABLE (TPL_NOTIFY);
STATIC EFI_EVENT             mVirtualAddressChangeEvent;

typedef struct {
  LIST_ENTRY    Link;
  EFI_GUID      Guid;
  UINTN         NameSize;
  CHAR16        Name[];
} PENDING_LOCK;

STATIC LIST_ENTRY  mEndOfDxeLocks    = INITIALIZE_LIST_HEAD_VARIABLE (mEndOfDxeLocks);
STATIC LIST_ENTRY  mReadyToBootLocks = INITIALIZE_LIST_HEAD_VARIABLE (mReadyToBootLocks);
STATIC BOOLEAN     mEndOfDxe;
STATIC BOOLEAN     mReadyToBoot;

//
// ASS has closed, and this driver answers from its own copy of the variables.
//
STATIC BOOLEAN  mRuntimeStore;
STATIC BOOLEAN  mRuntimePhase;
STATIC BOOLEAN  mPendingLocksAdded;

/**
  Raise the SMI and wait for the handler to change EAX.

  @param[in] Command  APM command byte of the service.
  @param[in] Tries    Number of times to raise the SMI.

  @return What the handler left in EAX, or Command if none answered.
**/
UINT32
EFIAPI
TriggerSmi (
  IN UINT32  Command,
  IN UINT32  Tries
  );

STATIC
VOID
LockMailbox (
  VOID
  )
{
  //
  // The operating system serializes runtime calls.
  //
  if (!EfiAtRuntime ()) {
    EfiAcquireLock (&mMailboxLock);
  }
}

STATIC
VOID
UnlockMailbox (
  VOID
  )
{
  if (!EfiAtRuntime ()) {
    EfiReleaseLock (&mMailboxLock);
  }
}

/**
  Run the command whose parameters are already in the mailbox.

  @param[in]  Command       COREBOOT_ASS_* command.
  @param[in]  Size          Size of the parameters.
  @param[out] ResponseSize  Size of the answer.

  @retval EFI_SUCCESS       ASS ran the command.
  @retval EFI_DEVICE_ERROR  ASS did not answer, or its answer is malformed.
  @retval Others            The error that ASS returned.
**/
STATIC
EFI_STATUS
SendRequest (
  IN  UINT32  Command,
  IN  UINTN   Size,
  OUT UINT32  *ResponseSize
  )
{
  UINT32  Result;

  mMailbox->Size    = (UINT32)Size;
  mMailbox->Command = Command;

  Result        = TriggerSmi (mApmCommand, SMI_TRIES);
  *ResponseSize = mMailbox->Size;

  //
  // ASS returns zero or an EFI error in 32 bits. An SMI that nobody answered
  // leaves the APM command in EAX, which is neither. Withdraw that request, so
  // that a late SMI cannot run it.
  //
  if ((Result != 0) && ((Result & BIT31) == 0)) {
    mMailbox->Command = 0;
    return EFI_DEVICE_ERROR;
  }

  if (*ResponseSize > COREBOOT_ASS_MAX_DATA) {
    return EFI_DEVICE_ERROR;
  }

  return (Result == 0) ? EFI_SUCCESS : ENCODE_ERROR (Result & ~BIT31);
}

/**
  See COREBOOT_ASS_CALL.
**/
STATIC
EFI_STATUS
EFIAPI
AssCall (
  IN     UINT32      Command,
  IN OUT VOID        *Params,
  IN     UINTN       Size,
  IN     CONST VOID  *Extra OPTIONAL,
  IN     UINTN       ExtraSize
  )
{
  EFI_STATUS  Status;
  UINT32      ResponseSize;

  if ((Size > COREBOOT_ASS_MAX_DATA) || (ExtraSize > COREBOOT_ASS_MAX_DATA - Size)) {
    return EFI_BAD_BUFFER_SIZE;
  }

  LockMailbox ();
  CopyMem (mMailbox->Data, Params, Size);
  if (ExtraSize != 0) {
    CopyMem (mMailbox->Data + Size, Extra, ExtraSize);
  }

  Status = SendRequest (Command, Size + ExtraSize, &ResponseSize);
  if (!EFI_ERROR (Status) && (ResponseSize != 0)) {
    if (ResponseSize == Size) {
      CopyMem (Params, mMailbox->Data, Size);
    } else {
      Status = EFI_DEVICE_ERROR;
    }
  }

  UnlockMailbox ();
  return Status;
}

/**
  Make a variable read-only until the next reset.

  @param[in] Guid      Vendor GUID.
  @param[in] Name      Variable name. May be unaligned.
  @param[in] NameSize  Size of Name, or zero for every variable of the GUID.

  @retval EFI_SUCCESS          The variable is locked.
  @retval EFI_ALREADY_STARTED  It was already locked.
  @retval EFI_WRITE_PROTECTED  The boot target may already be running.
  @retval Others               The variable could not be locked.
**/
STATIC
EFI_STATUS
LockVariable (
  IN CONST EFI_GUID  *Guid,
  IN CONST VOID      *Name,
  IN UINTN           NameSize
  )
{
  COREBOOT_ASS_POLICY  Policy;
  EFI_STATUS           Status;

  if (NameSize > MAX_UINT16) {
    return EFI_INVALID_PARAMETER;
  }

  CopyGuid (&Policy.Guid, Guid);
  Policy.NameSize = (UINT16)NameSize;
  Policy.Lock     = COREBOOT_ASS_POLICY_LOCK_NOW;
  Policy.Unused   = 0;
  Status          = AssCall (COREBOOT_ASS_ADD_POLICY, &Policy, sizeof (Policy), Name, NameSize);
  if (!EFI_ERROR (Status)) {
    RuntimeStoreAddLock (Guid, Name, (UINT16)NameSize);
  }

  return Status;
}

/**
  Keep a lock until it is time to send it.

  @param[in] Locks     List that keeps the lock.
  @param[in] Guid      Vendor GUID.
  @param[in] Name      Variable name.
  @param[in] NameSize  Size of Name, or zero for every variable of the GUID.

  @retval EFI_SUCCESS            The lock is in the list.
  @retval EFI_INVALID_PARAMETER  Name does not end with NameSize.
  @retval EFI_OUT_OF_RESOURCES   There is no memory to keep the lock.
**/
STATIC
EFI_STATUS
HoldLock (
  IN LIST_ENTRY      *Locks,
  IN CONST EFI_GUID  *Guid,
  IN CONST CHAR16    *Name,
  IN UINTN           NameSize
  )
{
  PENDING_LOCK  *Lock;

  if ((NameSize != 0) && (StrnSizeS (Name, NameSize / sizeof (CHAR16)) != NameSize)) {
    return EFI_INVALID_PARAMETER;
  }

  Lock = AllocatePool (sizeof (*Lock) + NameSize);
  if (Lock == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  CopyGuid (&Lock->Guid, Guid);
  Lock->NameSize = NameSize;
  CopyMem (Lock->Name, Name, NameSize);
  InsertTailList (Locks, &Lock->Link);
  return EFI_SUCCESS;
}

/**
  Send the locks in a list. One that fails stays in the list for the next call.

  @param[in] Locks  List of locks.
**/
STATIC
VOID
SendLocks (
  IN LIST_ENTRY  *Locks
  )
{
  PENDING_LOCK  *Lock;
  LIST_ENTRY    *Link;
  LIST_ENTRY    *Next;
  EFI_STATUS    Status;

  BASE_LIST_FOR_EACH_SAFE (Link, Next, Locks) {
    Lock   = BASE_CR (Link, PENDING_LOCK, Link);
    Status = LockVariable (&Lock->Guid, Lock->Name, Lock->NameSize);
    if (EFI_ERROR (Status) && (Status != EFI_ALREADY_STARTED)) {
      DEBUG ((
        DEBUG_ERROR,
        "ASS: cannot lock %g %s: %r\n",
        &Lock->Guid,
        (Lock->NameSize != 0) ? Lock->Name : L"*",
        Status
        ));
      continue;
    }

    RemoveEntryList (&Lock->Link);
    FreePool (Lock);
  }
}

/**
  Close lock registration and send the locks that were asked for.

  EDK2 records a lock when it is asked for but enforces none until EndOfDxe, and
  BDS writes several variables in between. ASS enforces a lock at once.
**/
STATIC
VOID
EFIAPI
EndOfDxe (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  mEndOfDxe = TRUE;
  RuntimeStoreEndOfDxe ();
  SendLocks (&mEndOfDxeLocks);
}

/**
  Send the locks that are still pending and move ASS to the next boot phase.

  A ReadyToBoot failure does not stop the boot. The image policy asks for
  ReadyToBoot again before an external image can run.
**/
STATIC
EFI_STATUS
SetPhase (
  IN UINT32  Phase
  )
{
  EFI_STATUS  Status;

  EndOfDxe (NULL, NULL);
  mReadyToBoot = TRUE;
  SendLocks (&mReadyToBootLocks);

  Status = AssCall (COREBOOT_ASS_SET_PHASE, &Phase, sizeof (Phase), NULL, 0);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "ASS: phase %u failed: %r\n", Phase, Status));
  }

  return Status;
}

/**
  See COREBOOT_ASS_READY_TO_BOOT.
**/
STATIC
EFI_STATUS
EFIAPI
ReadyToBoot (
  VOID
  )
{
  RuntimeStoreReadyToBoot ();
  return SetPhase (COREBOOT_ASS_PHASE_READY_TO_BOOT);
}

/**
  Copy every variable from ASS to the runtime store.

  @retval EFI_SUCCESS  The runtime store has all variables.
  @retval Others       It does not.
**/
STATIC
EFI_STATUS
CopyVariables (
  VOID
  )
{
  COREBOOT_ASS_NEXT_NAME  *Next;
  COREBOOT_ASS_VARIABLE   *Variable;
  EFI_STATUS              Status;
  UINT32                  NameSize;
  UINT32                  ResponseSize;

  RuntimeStoreClear ();
  Next     = (COREBOOT_ASS_NEXT_NAME *)mMailbox->Data;
  Variable = (COREBOOT_ASS_VARIABLE *)mMailbox->Data;
  NameSize = sizeof (CHAR16);
  ZeroMem (Next, sizeof (*Next) + NameSize);

  while (TRUE) {
    Next->NameSize = COREBOOT_ASS_MAX_VARIABLE;
    Status         = SendRequest (COREBOOT_ASS_GET_NEXT_NAME, sizeof (*Next) + NameSize, &ResponseSize);
    if (EFI_ERROR (Status)) {
      return (Status == EFI_NOT_FOUND) ? EFI_SUCCESS : Status;
    }

    NameSize = Next->NameSize;
    if ((NameSize > COREBOOT_ASS_MAX_VARIABLE) || (ResponseSize != sizeof (*Next) + NameSize)) {
      return EFI_DEVICE_ERROR;
    }

    CopyMem (Variable->Name, Next->Name, NameSize);
    Variable->Attributes = 0;
    Variable->NameSize   = NameSize;
    Variable->DataSize   = COREBOOT_ASS_MAX_VARIABLE;
    Status               = SendRequest (COREBOOT_ASS_GET_VARIABLE, sizeof (*Variable) + NameSize, &ResponseSize);
    if (EFI_ERROR (Status)) {
      return Status;
    }

    if ((Variable->NameSize != NameSize) || (Variable->DataSize > COREBOOT_ASS_MAX_VARIABLE - NameSize) ||
        (ResponseSize != sizeof (*Variable) + NameSize + Variable->DataSize))
    {
      return EFI_DEVICE_ERROR;
    }

    Status = RuntimeStoreAdd (Variable);
    if (EFI_ERROR (Status)) {
      return Status;
    }

    CopyMem (Next->Name, Variable->Name, NameSize);
  }
}

/**
  Give the runtime store the locks that are still in a list.

  @param[in] Locks  List of locks.
**/
STATIC
VOID
AddPendingLocks (
  IN LIST_ENTRY  *Locks
  )
{
  PENDING_LOCK  *Lock;
  LIST_ENTRY    *Link;

  BASE_LIST_FOR_EACH (Link, Locks) {
    Lock = BASE_CR (Link, PENDING_LOCK, Link);
    RuntimeStoreAddLock (&Lock->Guid, Lock->Name, (UINT16)Lock->NameSize);
  }
}

/**
  Enter the runtime phase and, if possible, take the variables over from ASS.

  ASS hides boot-only variables in the runtime phase, so copy them before it.
**/
STATIC
EFI_STATUS
ExitBootServices (
  VOID
  )
{
  EFI_STATUS  Status;
  EFI_STATUS  CopyStatus;
  UINT32      Phase;

  if (mRuntimePhase) {
    return EFI_SUCCESS;
  }

  //
  // Hold the locks that ASS refused too. Their callers were told that they are
  // held.
  //
  if (!mPendingLocksAdded) {
    AddPendingLocks (&mEndOfDxeLocks);
    AddPendingLocks (&mReadyToBootLocks);
    mPendingLocksAdded = TRUE;
  }

  LockMailbox ();
  CopyStatus = CopyVariables ();
  UnlockMailbox ();

  Status = SetPhase (COREBOOT_ASS_PHASE_RUNTIME);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  mRuntimePhase = TRUE;

  //
  // The window can be used only now: ASS locks the flash controller when it
  // enters the runtime phase.
  //
  if (!EFI_ERROR (CopyStatus) && !RuntimeStoreUsable ()) {
    CopyStatus = EFI_UNSUPPORTED;
  }

  if (!EFI_ERROR (CopyStatus)) {
    Phase         = COREBOOT_ASS_PHASE_CLOSED;
    CopyStatus    = AssCall (COREBOOT_ASS_SET_PHASE, &Phase, sizeof (Phase), NULL, 0);
    mRuntimeStore = !EFI_ERROR (CopyStatus);
  }

  DEBUG ((DEBUG_INFO, "ASS: runtime variables without SMM: %r\n", CopyStatus));
  return EFI_SUCCESS;
}

/**
  See COREBOOT_ASS_LOCK_AT_READY_TO_BOOT.
**/
STATIC
EFI_STATUS
EFIAPI
LockAtReadyToBoot (
  IN CONST EFI_GUID  *Guid,
  IN CONST CHAR16    *Name
  )
{
  if (mReadyToBoot) {
    return EFI_WRITE_PROTECTED;
  }

  return HoldLock (&mReadyToBootLocks, Guid, Name, StrSize (Name));
}

/**
  Translate GetVariable and SetVariable.
**/
STATIC
EFI_STATUS
AccessVariable (
  IN     UINT32                                    Command,
  IN OUT SMM_VARIABLE_COMMUNICATE_ACCESS_VARIABLE  *Message,
  IN     UINTN                                     MessageSize
  )
{
  COREBOOT_ASS_VARIABLE  *Variable;
  EFI_STATUS             Status;
  UINTN                  Room;
  UINTN                  Size;
  UINT32                 DataSize;
  UINT32                 ResponseSize;

  if (MessageSize < OFFSET_OF (SMM_VARIABLE_COMMUNICATE_ACCESS_VARIABLE, Name)) {
    return EFI_INVALID_PARAMETER;
  }

  Room = MIN (
           MessageSize - OFFSET_OF (SMM_VARIABLE_COMMUNICATE_ACCESS_VARIABLE, Name),
           COREBOOT_ASS_MAX_VARIABLE
           );
  if ((Message->NameSize > Room) || (Message->DataSize > Room - Message->NameSize)) {
    return EFI_INVALID_PARAMETER;
  }

  if (mRuntimeStore) {
    LockMailbox ();
    if (Command == COREBOOT_ASS_SET_VARIABLE) {
      Status = RuntimeStoreSet (
                 &Message->Guid,
                 Message->Name,
                 Message->NameSize,
                 Message->Attributes,
                 (UINT8 *)Message->Name + Message->NameSize,
                 Message->DataSize
                 );
    } else {
      Status = RuntimeStoreGet (
                 &Message->Guid,
                 Message->Name,
                 Message->NameSize,
                 &Message->Attributes,
                 &Message->DataSize,
                 (UINT8 *)Message->Name + Message->NameSize
                 );
    }

    UnlockMailbox ();
    return Status;
  }

  //
  // With zero attributes, ASS uses the stored attributes to check deletion.
  //
  if ((Command == COREBOOT_ASS_SET_VARIABLE) && EfiAtRuntime () &&
      (Message->Attributes != 0) && ((Message->Attributes & EFI_VARIABLE_RUNTIME_ACCESS) == 0))
  {
    return EFI_INVALID_PARAMETER;
  }

  LockMailbox ();
  Variable = (COREBOOT_ASS_VARIABLE *)mMailbox->Data;
  CopyGuid (&Variable->Guid, &Message->Guid);
  Variable->Attributes = Message->Attributes;
  Variable->NameSize   = (UINT32)Message->NameSize;
  Variable->DataSize   = (UINT32)Message->DataSize;

  Size = Message->NameSize;
  if (Command == COREBOOT_ASS_SET_VARIABLE) {
    Size += Message->DataSize;
  }

  CopyMem (Variable->Name, Message->Name, Size);
  Status = SendRequest (Command, sizeof (*Variable) + Size, &ResponseSize);
  if ((Command == COREBOOT_ASS_SET_VARIABLE) && !EFI_ERROR (Status)) {
    RuntimeStoreSetMorKey (
      &Message->Guid,
      Message->Name,
      (UINT8 *)Message->Name + Message->NameSize,
      Message->DataSize
      );
  }

  if ((Command == COREBOOT_ASS_SET_VARIABLE) ||
      (EFI_ERROR (Status) && (Status != EFI_BUFFER_TOO_SMALL)))
  {
    goto Done;
  }

  DataSize = Variable->DataSize;
  Size     = sizeof (*Variable);
  if (!EFI_ERROR (Status)) {
    if (DataSize > Message->DataSize) {
      Status = EFI_DEVICE_ERROR;
      goto Done;
    }

    Size += Message->NameSize + DataSize;
  }

  if (ResponseSize != Size) {
    Status = EFI_DEVICE_ERROR;
    goto Done;
  }

  Message->Attributes = Variable->Attributes;
  Message->DataSize   = DataSize;
  if (!EFI_ERROR (Status)) {
    CopyMem (
      (UINT8 *)Message->Name + Message->NameSize,
      Variable->Name + Message->NameSize,
      DataSize
      );
  }

Done:
  UnlockMailbox ();
  return Status;
}

/**
  Translate GetNextVariableName.
**/
STATIC
EFI_STATUS
GetNextVariableName (
  IN OUT SMM_VARIABLE_COMMUNICATE_GET_NEXT_VARIABLE_NAME  *Message,
  IN     UINTN                                            MessageSize
  )
{
  COREBOOT_ASS_NEXT_NAME  *Next;
  EFI_STATUS              Status;
  UINTN                   Room;
  UINTN                   Size;
  UINT32                  NameSize;
  UINT32                  ResponseSize;

  if (MessageSize < OFFSET_OF (SMM_VARIABLE_COMMUNICATE_GET_NEXT_VARIABLE_NAME, Name)) {
    return EFI_INVALID_PARAMETER;
  }

  Room = MIN (
           MessageSize - OFFSET_OF (SMM_VARIABLE_COMMUNICATE_GET_NEXT_VARIABLE_NAME, Name),
           COREBOOT_ASS_MAX_DATA - sizeof (*Next)
           );
  Size = StrnSizeS (Message->Name, Room / sizeof (CHAR16));
  if (Size > Room) {
    return EFI_INVALID_PARAMETER;
  }

  if (mRuntimeStore) {
    LockMailbox ();
    Message->NameSize = MIN (Message->NameSize, Room);
    Status            = RuntimeStoreGetNext (&Message->Guid, Message->Name, &Message->NameSize);
    UnlockMailbox ();
    return Status;
  }

  LockMailbox ();
  Next = (COREBOOT_ASS_NEXT_NAME *)mMailbox->Data;
  CopyGuid (&Next->Guid, &Message->Guid);
  Next->NameSize = (UINT32)MIN (Message->NameSize, Room);
  CopyMem (Next->Name, Message->Name, Size);
  Status = SendRequest (COREBOOT_ASS_GET_NEXT_NAME, sizeof (*Next) + Size, &ResponseSize);
  if (EFI_ERROR (Status) && (Status != EFI_BUFFER_TOO_SMALL)) {
    goto Done;
  }

  NameSize = Next->NameSize;
  Size     = sizeof (*Next);
  if (!EFI_ERROR (Status)) {
    if (NameSize > Message->NameSize) {
      Status = EFI_DEVICE_ERROR;
      goto Done;
    }

    Size += NameSize;
  }

  if (ResponseSize != Size) {
    Status = EFI_DEVICE_ERROR;
    goto Done;
  }

  Message->NameSize = NameSize;
  if (!EFI_ERROR (Status)) {
    CopyGuid (&Message->Guid, &Next->Guid);
    CopyMem (Message->Name, Next->Name, NameSize);
  }

Done:
  UnlockMailbox ();
  return Status;
}

/**
  Translate QueryVariableInfo.
**/
STATIC
EFI_STATUS
QueryVariableInfo (
  IN OUT SMM_VARIABLE_COMMUNICATE_QUERY_VARIABLE_INFO  *Message
  )
{
  COREBOOT_ASS_QUERY  Query;
  EFI_STATUS          Status;

  if (mRuntimeStore) {
    return RuntimeStoreQuery (
             Message->Attributes,
             &Message->MaximumVariableStorageSize,
             &Message->RemainingVariableStorageSize,
             &Message->MaximumVariableSize
             );
  }

  ZeroMem (&Query, sizeof (Query));
  Query.Attributes = Message->Attributes;
  Status           = AssCall (COREBOOT_ASS_QUERY_VARIABLE, &Query, sizeof (Query), NULL, 0);
  if (!EFI_ERROR (Status)) {
    Message->MaximumVariableStorageSize   = Query.MaximumStorage;
    Message->RemainingVariableStorageSize = Query.RemainingStorage;
    Message->MaximumVariableSize          = Query.MaximumVariable;
  }

  return Status;
}

/**
  Answer a message for the variable service.

  @param[in,out] Header  Function and its payload.
  @param[in]     Size    Size of the payload.

  @return The status of the function.
**/
STATIC
EFI_STATUS
VariableMessage (
  IN OUT SMM_VARIABLE_COMMUNICATE_HEADER  *Header,
  IN     UINTN                            Size
  )
{
  SMM_VARIABLE_COMMUNICATE_LOCK_VARIABLE  *Lock;

  switch (Header->Function) {
    case SMM_VARIABLE_FUNCTION_GET_VARIABLE:
      return AccessVariable (COREBOOT_ASS_GET_VARIABLE, (VOID *)Header->Data, Size);

    case SMM_VARIABLE_FUNCTION_SET_VARIABLE:
      return AccessVariable (COREBOOT_ASS_SET_VARIABLE, (VOID *)Header->Data, Size);

    case SMM_VARIABLE_FUNCTION_GET_NEXT_VARIABLE_NAME:
      return GetNextVariableName ((VOID *)Header->Data, Size);

    case SMM_VARIABLE_FUNCTION_QUERY_VARIABLE_INFO:
      if (Size < sizeof (SMM_VARIABLE_COMMUNICATE_QUERY_VARIABLE_INFO)) {
        return EFI_INVALID_PARAMETER;
      }

      return QueryVariableInfo ((VOID *)Header->Data);

    case SMM_VARIABLE_FUNCTION_READY_TO_BOOT:
      return ReadyToBoot ();

    case SMM_VARIABLE_FUNCTION_EXIT_BOOT_SERVICE:
      return ExitBootServices ();

    case SMM_VARIABLE_FUNCTION_LOCK_VARIABLE:
      Lock = (VOID *)Header->Data;
      if ((Size < OFFSET_OF (SMM_VARIABLE_COMMUNICATE_LOCK_VARIABLE, Name)) ||
          (Lock->NameSize > Size - OFFSET_OF (SMM_VARIABLE_COMMUNICATE_LOCK_VARIABLE, Name)))
      {
        return EFI_INVALID_PARAMETER;
      }

      if (mEndOfDxe) {
        return EFI_ACCESS_DENIED;
      }

      return HoldLock (&mEndOfDxeLocks, &Lock->Guid, Lock->Name, Lock->NameSize);

    case SMM_VARIABLE_FUNCTION_GET_PAYLOAD_SIZE:
      if (Size < sizeof (SMM_VARIABLE_COMMUNICATE_GET_PAYLOAD_SIZE)) {
        return EFI_INVALID_PARAMETER;
      }

      ((SMM_VARIABLE_COMMUNICATE_GET_PAYLOAD_SIZE *)Header->Data)->VariablePayloadSize =
        OFFSET_OF (SMM_VARIABLE_COMMUNICATE_ACCESS_VARIABLE, Name) + COREBOOT_ASS_MAX_VARIABLE;
      return EFI_SUCCESS;

    default:
      return EFI_UNSUPPORTED;
  }
}

/**
  Answer a message for the variable policy engine.

  @param[in,out] Header  Command and its payload.
  @param[in]     Size    Size of the payload.

  @return The status of the command.
**/
STATIC
EFI_STATUS
PolicyMessage (
  IN OUT VAR_CHECK_POLICY_COMM_HEADER  *Header,
  IN     UINTN                         Size
  )
{
  VARIABLE_POLICY_ENTRY  *Entry;

  if ((Header->Signature != VAR_CHECK_POLICY_COMM_SIG) ||
      (Header->Revision != VAR_CHECK_POLICY_COMM_REVISION))
  {
    return EFI_INVALID_PARAMETER;
  }

  switch (Header->Command) {
    case VAR_CHECK_POLICY_COMMAND_REGISTER:
      if (mEndOfDxe) {
        return EFI_WRITE_PROTECTED;
      }

      Entry = (VOID *)(Header + 1);
      if ((Size < sizeof (*Entry)) || (Entry->Version != VARIABLE_POLICY_ENTRY_REVISION) ||
          (Entry->Size > Size) || (Entry->OffsetToName > Entry->Size) ||
          (Entry->OffsetToName < sizeof (*Entry)))
      {
        return EFI_INVALID_PARAMETER;
      }

      //
      // This policy only limits the size and attributes. ASS does not enforce
      // those limits, but the RTC and monotonic counter drivers assert that the
      // policy is accepted.
      //
      if (Entry->LockPolicyType == VARIABLE_POLICY_TYPE_NO_LOCK) {
        return EFI_SUCCESS;
      }

      //
      // ASS can only lock a variable for good. Report the other kinds the way
      // EDK2 reports an engine that takes no more policies.
      //
      if (Entry->LockPolicyType != VARIABLE_POLICY_TYPE_LOCK_NOW) {
        return EFI_WRITE_PROTECTED;
      }

      return HoldLock (
               &mEndOfDxeLocks,
               &Entry->Namespace,
               (CHAR16 *)((UINT8 *)Entry + Entry->OffsetToName),
               Entry->Size - Entry->OffsetToName
               );

    case VAR_CHECK_POLICY_COMMAND_IS_ENABLED:
      if (Size < sizeof (VAR_CHECK_POLICY_COMM_IS_ENABLED_PARAMS)) {
        return EFI_INVALID_PARAMETER;
      }

      ((VAR_CHECK_POLICY_COMM_IS_ENABLED_PARAMS *)(Header + 1))->State = TRUE;
      return EFI_SUCCESS;

    case VAR_CHECK_POLICY_COMMAND_DISABLE:
      return EFI_WRITE_PROTECTED;

    default:
      return EFI_UNSUPPORTED;
  }
}

STATIC
EFI_STATUS
EFIAPI
MmCommunicate2 (
  IN CONST EFI_MM_COMMUNICATION2_PROTOCOL  *This,
  IN OUT VOID                              *CommunicationBufferPhysical,
  IN OUT VOID                              *CommunicationBufferVirtual,
  IN OUT UINTN                             *CommunicationSize OPTIONAL
  )
{
  EFI_MM_COMMUNICATE_HEADER        *Header;
  SMM_VARIABLE_COMMUNICATE_HEADER  *Variable;
  VAR_CHECK_POLICY_COMM_HEADER     *Policy;

  if ((CommunicationBufferPhysical == NULL) || (CommunicationBufferVirtual == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  Header = CommunicationBufferVirtual;
  if ((CommunicationSize != NULL) &&
      ((*CommunicationSize < OFFSET_OF (EFI_MM_COMMUNICATE_HEADER, Data)) ||
       (Header->MessageLength > *CommunicationSize - OFFSET_OF (EFI_MM_COMMUNICATE_HEADER, Data))))
  {
    return EFI_INVALID_PARAMETER;
  }

  if (CompareGuid (&Header->HeaderGuid, &gEfiSmmVariableProtocolGuid)) {
    if (Header->MessageLength < SMM_VARIABLE_COMMUNICATE_HEADER_SIZE) {
      return EFI_INVALID_PARAMETER;
    }

    Variable               = (VOID *)Header->Data;
    Variable->ReturnStatus = VariableMessage (
                               Variable,
                               Header->MessageLength - SMM_VARIABLE_COMMUNICATE_HEADER_SIZE
                               );
    return EFI_SUCCESS;
  }

  if (CompareGuid (&Header->HeaderGuid, &gVarCheckPolicyLibMmiHandlerGuid)) {
    if (Header->MessageLength < sizeof (*Policy)) {
      return EFI_INVALID_PARAMETER;
    }

    Policy         = (VOID *)Header->Data;
    Policy->Result = PolicyMessage (Policy, Header->MessageLength - sizeof (*Policy));
    return EFI_SUCCESS;
  }

  return EFI_UNSUPPORTED;
}

STATIC EFI_MM_COMMUNICATION2_PROTOCOL  mMmCommunication2 = {
  MmCommunicate2
};

STATIC COREBOOT_ASS_MAILBOX_PROTOCOL  mAssMailbox = {
  AssCall,
  ReadyToBoot,
  LockAtReadyToBoot
};

STATIC
VOID
EFIAPI
VirtualAddressChange (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  RuntimeStoreConvertPointers ();
  EfiConvertPointer (0, (VOID **)&mMailbox);
  EfiConvertPointer (0, (VOID **)&mMmCommunication2.Communicate);
}

EFI_STATUS
EFIAPI
CorebootMmCommunicationEntryPoint (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  struct cb_efi_variable_service                *Service;
  struct cb_efi_variable_window                 *Window;
  EFI_GCD_MEMORY_SPACE_DESCRIPTOR               Descriptor;
  SMM_VARIABLE_COMMUNICATE_QUERY_VARIABLE_INFO  Info;
  EFI_STATUS                                    Status;
  EFI_HANDLE                                    Handle;
  EFI_EVENT                                     EndOfDxeEvent;
  UINT64                                        Attributes;
  UINT64                                        Capacity;

  Service = FindCbTag (CB_TAG_EFI_VARIABLE_SERVICE);
  if ((Service == NULL) || (Service->size != sizeof (*Service)) ||
      (Service->revision != COREBOOT_ASS_MAILBOX_REVISION) || (Service->apm_command == 0) ||
      (Service->mailbox_size != COREBOOT_ASS_MAILBOX_SIZE) || (Service->mailbox == 0) ||
      ((Service->mailbox & EFI_PAGE_MASK) != 0) ||
      (Service->mailbox > MAX_UINT32 - COREBOOT_ASS_MAILBOX_SIZE))
  {
    return EFI_UNSUPPORTED;
  }

  Status = gDS->GetMemorySpaceDescriptor (Service->mailbox, &Descriptor);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  if ((Service->mailbox < Descriptor.BaseAddress) ||
      (Service->mailbox - Descriptor.BaseAddress > Descriptor.Length) ||
      (Service->mailbox_size > Descriptor.Length -
       (Service->mailbox - Descriptor.BaseAddress)))
  {
    return EFI_UNSUPPORTED;
  }

  if (Descriptor.GcdMemoryType == EfiGcdMemoryTypeNonExistent) {
    Attributes = EFI_MEMORY_WB | EFI_MEMORY_RUNTIME;
    Status     = gDS->AddMemorySpace (
                        EfiGcdMemoryTypeReserved,
                        Service->mailbox,
                        Service->mailbox_size,
                        Attributes
                        );
    if (EFI_ERROR (Status)) {
      return Status;
    }
  } else if (Descriptor.GcdMemoryType != EfiGcdMemoryTypeReserved) {
    return EFI_UNSUPPORTED;
  } else {
    Attributes = Descriptor.Attributes | EFI_MEMORY_RUNTIME;
  }

  Status = gDS->SetMemorySpaceAttributes (
                  Service->mailbox,
                  Service->mailbox_size,
                  Attributes
                  );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  mMailbox    = (VOID *)(UINTN)Service->mailbox;
  mApmCommand = Service->apm_command;

  //
  // Offer the variable services only if ASS answers and can read its store.
  //
  ZeroMem (&Info, sizeof (Info));
  Info.Attributes = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS;
  Status          = QueryVariableInfo (&Info);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "ASS: variable service is unavailable: %r\n", Status));
    return Status;
  }

  //
  // Without the window, or room for the variables, ASS serves them at runtime.
  //
  Window = FindCbTag (CB_TAG_EFI_VARIABLE_WINDOW);
  if ((Window != NULL) && (Window->size == sizeof (*Window)) && (Window->spi_bar <= MAX_UINT32)) {
    Capacity        = Info.MaximumVariableStorageSize + Window->window_size;
    Info.Attributes = EFI_VARIABLE_BOOTSERVICE_ACCESS;
    Status          = QueryVariableInfo (&Info);
    if (!EFI_ERROR (Status)) {
      Capacity += Info.MaximumVariableStorageSize;
      Status    = RuntimeStoreInit ((UINTN)Window->spi_bar, Window->offset, Window->window_size, (UINTN)Capacity);
    }

    if (EFI_ERROR (Status)) {
      DEBUG ((DEBUG_ERROR, "ASS: runtime variables need SMM: %r\n", Status));
    }
  }

  //
  // The stock variable driver also enforces locks from a TPL_CALLBACK
  // notification.
  //
  Status = gBS->CreateEventEx (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  EndOfDxe,
                  NULL,
                  &gEfiEndOfDxeEventGroupGuid,
                  &EndOfDxeEvent
                  );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = gBS->CreateEventEx (
                  EVT_NOTIFY_SIGNAL,
                  TPL_NOTIFY,
                  VirtualAddressChange,
                  NULL,
                  &gEfiEventVirtualAddressChangeGuid,
                  &mVirtualAddressChangeEvent
                  );
  if (EFI_ERROR (Status)) {
    gBS->CloseEvent (EndOfDxeEvent);
    return Status;
  }

  Handle = NULL;
  Status = gBS->InstallMultipleProtocolInterfaces (
                  &Handle,
                  &gCorebootAssMailboxProtocolGuid,
                  &mAssMailbox,
                  &gEfiMmCommunication2ProtocolGuid,
                  &mMmCommunication2,
                  &gEfiSmmVariableProtocolGuid,
                  NULL,
                  &gSmmVariableWriteGuid,
                  NULL,
                  NULL
                  );
  if (EFI_ERROR (Status)) {
    gBS->CloseEvent (EndOfDxeEvent);
    gBS->CloseEvent (mVirtualAddressChangeEvent);
    mVirtualAddressChangeEvent = NULL;
    return Status;
  }

  return EFI_SUCCESS;
}
