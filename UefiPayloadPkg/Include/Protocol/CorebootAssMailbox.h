/** @file
  The mailbox of coreboot's Authorised Store Service (ASS), and the boot-time
  protocol for payload code that needs more of it than the variable services.

  The structures match src/commonlib/bsd/include/commonlib/bsd/ass_mailbox.h in
  coreboot. All fields are little endian and all sizes are in bytes.

  Copyright (c) 2026, Star Labs Systems. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#define COREBOOT_ASS_MAILBOX_REVISION  1
#define COREBOOT_ASS_MAILBOX_SIZE      0x20000

#define COREBOOT_ASS_GET_VARIABLE     1
#define COREBOOT_ASS_GET_NEXT_NAME    2
#define COREBOOT_ASS_SET_VARIABLE     3
#define COREBOOT_ASS_QUERY_VARIABLE   4
#define COREBOOT_ASS_SET_PHASE        5
#define COREBOOT_ASS_ADD_POLICY       6
#define COREBOOT_ASS_CAPSULE_INFO     0x10
#define COREBOOT_ASS_CAPSULE_BEGIN    0x11
#define COREBOOT_ASS_CAPSULE_PROGRAM  0x12
#define COREBOOT_ASS_CAPSULE_CLOSE    0x13

#define COREBOOT_ASS_PHASE_READY_TO_BOOT  1
#define COREBOOT_ASS_PHASE_RUNTIME        2
#define COREBOOT_ASS_PHASE_CLOSED         3  ///< ASS refuses all requests until reset.

#define COREBOOT_ASS_POLICY_LOCK_NOW  1

#pragma pack(1)

typedef struct {
  UINT32    Command;   ///< Cleared by ASS when it answers.
  UINT32    Size;      ///< Bytes of Data sent, then bytes returned.
  UINT8     Data[];
} COREBOOT_ASS_MAILBOX;

///
/// The name follows, then the data.
///
typedef struct {
  EFI_GUID    Guid;
  UINT32      Attributes;
  UINT32      NameSize;
  UINT32      DataSize;
  UINT8       Name[];
} COREBOOT_ASS_VARIABLE;

///
/// The current name follows. The next one replaces it.
///
typedef struct {
  EFI_GUID    Guid;
  UINT32      NameSize;
  UINT8       Name[];
} COREBOOT_ASS_NEXT_NAME;

typedef struct {
  UINT64    MaximumStorage;
  UINT64    RemainingStorage;
  UINT64    MaximumVariable;
  UINT32    Attributes;
} COREBOOT_ASS_QUERY;

///
/// The name follows. Without one, the policy covers every name of the GUID.
///
typedef struct {
  EFI_GUID    Guid;
  UINT16      NameSize;
  UINT8       Lock;
  UINT8       Unused;
} COREBOOT_ASS_POLICY;

typedef struct {
  UINT32    FlashSize;
  UINT32    BlockSize;
} COREBOOT_ASS_CAPSULE_GEOMETRY;

typedef struct {
  UINT64    Address;
  UINT32    Size;
  UINT32    HeaderSize;
  UINT32    Transaction;
} COREBOOT_ASS_CAPSULE_START;

typedef struct {
  UINT32    Transaction;
  UINT32    Block;
} COREBOOT_ASS_CAPSULE_BLOCK;

#pragma pack()

STATIC_ASSERT (sizeof (COREBOOT_ASS_MAILBOX) == 8, "ASS mailbox ABI");
STATIC_ASSERT (sizeof (COREBOOT_ASS_VARIABLE) == 28, "ASS mailbox ABI");
STATIC_ASSERT (sizeof (COREBOOT_ASS_NEXT_NAME) == 20, "ASS mailbox ABI");
STATIC_ASSERT (sizeof (COREBOOT_ASS_QUERY) == 28, "ASS mailbox ABI");
STATIC_ASSERT (sizeof (COREBOOT_ASS_POLICY) == 20, "ASS mailbox ABI");
STATIC_ASSERT (sizeof (COREBOOT_ASS_CAPSULE_GEOMETRY) == 8, "ASS mailbox ABI");
STATIC_ASSERT (sizeof (COREBOOT_ASS_CAPSULE_START) == 20, "ASS mailbox ABI");
STATIC_ASSERT (sizeof (COREBOOT_ASS_CAPSULE_BLOCK) == 8, "ASS mailbox ABI");

/// The most bytes that one request can carry.
#define COREBOOT_ASS_MAX_DATA  (COREBOOT_ASS_MAILBOX_SIZE - sizeof (COREBOOT_ASS_MAILBOX))

/// The most name and data that one variable can have.
#define COREBOOT_ASS_MAX_VARIABLE  (COREBOOT_ASS_MAX_DATA - sizeof (COREBOOT_ASS_VARIABLE))

/**
  Send one command. Only for use during boot.

  @param[in]      Command    COREBOOT_ASS_* command.
  @param[in,out]  Params     The command's parameters. Replaced by the answer.
  @param[in]      Size       Size of Params.
  @param[in]      Extra      Bytes to send after Params, or NULL.
  @param[in]      ExtraSize  Size of Extra.

  @retval EFI_SUCCESS          ASS ran the command.
  @retval EFI_BAD_BUFFER_SIZE  The request does not fit in the mailbox.
  @retval EFI_DEVICE_ERROR     ASS did not answer, or its answer is malformed.
  @retval Others               The error that ASS returned.
**/
typedef
EFI_STATUS
(EFIAPI *COREBOOT_ASS_CALL)(
  IN     UINT32      Command,
  IN OUT VOID        *Params,
  IN     UINTN       Size,
  IN     CONST VOID  *Extra OPTIONAL,
  IN     UINTN       ExtraSize
  );

/**
  Tell ASS that the boot target is about to run. This ends capsule programming
  and policy registration.

  @retval EFI_SUCCESS  ASS entered the phase.
  @retval Others       ASS did not confirm the phase.
**/
typedef
EFI_STATUS
(EFIAPI *COREBOOT_ASS_READY_TO_BOOT)(
  VOID
  );

/**
  Make a variable read-only when ASS enters ReadyToBoot. Setup can write it until
  then.

  ASS takes no locks once it is in that phase. An external image can bring the
  phase forward, so a ReadyToBoot event is too late to ask for one.

  @param[in] Guid  Vendor GUID.
  @param[in] Name  Variable name.

  @retval EFI_SUCCESS           The variable will be locked.
  @retval EFI_WRITE_PROTECTED   ASS is already in that phase.
  @retval EFI_OUT_OF_RESOURCES  There is no memory to record the lock.
**/
typedef
EFI_STATUS
(EFIAPI *COREBOOT_ASS_LOCK_AT_READY_TO_BOOT)(
  IN CONST EFI_GUID  *Guid,
  IN CONST CHAR16    *Name
  );

typedef struct {
  COREBOOT_ASS_CALL                     Call;
  COREBOOT_ASS_READY_TO_BOOT            ReadyToBoot;
  COREBOOT_ASS_LOCK_AT_READY_TO_BOOT    LockAtReadyToBoot;
} COREBOOT_ASS_MAILBOX_PROTOCOL;

extern EFI_GUID  gCorebootAssMailboxProtocolGuid;
