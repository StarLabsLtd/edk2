/** @file
   Enroll default PK, KEK, DB and DBX

   Copyright (C) 2014, Red Hat, Inc.

   This program and the accompanying materials are licensed and made available
   under the terms and conditions of the BSD License which accompanies this
   distribution. The full text of the license may be found at
   http://opensource.org/licenses/bsd-license.

   THE PROGRAM IS DISTRIBUTED UNDER THE BSD LICENSE ON AN "AS IS" BASIS, WITHOUT
   WARRANTIES OR REPRESENTATIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED.
 **/

#include <Guid/AuthenticatedVariableFormat.h>
#include <Guid/GlobalVariable.h>
#include <Guid/ImageAuthentication.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PcdLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/DxeServicesLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>

#include "EnrollDefaultKeys.h"

//
// coreboot's ASS creates this when it serves the default keys from flash.
//
#define ASS_CUSTOM_KEYS_NAME  L"CustomKeys"

/**
   Enroll a set of certificates in a global variable, overwriting it.

   The variable will be rewritten with NV+BS+RT+AT attributes.

   @param[in] VariableName  The name of the variable to overwrite.

   @param[in] VendorGuid    The namespace (ie. vendor GUID) of the variable to
                           overwrite.

   @param[in] CertType      The GUID determining the type of all the
                           certificates in the set that is passed in. For
                           example, gEfiCertX509Guid stands for DER-encoded
                           X.509 certificates, while gEfiCertSha256Guid stands
                           for SHA256 image hashes.

   @param[in] ...           A list of

                             IN CONST UINT8    *Cert,
                             IN UINTN          CertSize,
                             IN CONST EFI_GUID *OwnerGuid

                           triplets. If the first component of a triplet is
                           NULL, then the other two components are not
                           accessed, and processing is terminated. The list of
                           certificates is enrolled in the variable specified,
                           overwriting it. The OwnerGuid component identifies
                           the agent installing the certificate.

   @retval EFI_INVALID_PARAMETER  The triplet list is empty (ie. the first Cert
                                 value is NULL), or one of the CertSize values
                                 is 0, or one of the CertSize values would
                                 overflow the accumulated UINT32 data size.

   @retval EFI_OUT_OF_RESOURCES   Out of memory while formatting variable
                                 payload.

   @retval EFI_SUCCESS            Enrollment successful; the variable has been
                                 overwritten (or created).

   @return                        Error codes from gRT->GetTime() and
                                 gRT->SetVariable().
 **/
STATIC
EFI_STATUS
EFIAPI
EnrollListOfCerts (
  IN CHAR16   *VariableName,
  IN EFI_GUID *VendorGuid,
  IN EFI_GUID *CertType,
  ...
  )
{
  UINTN DataSize;
  SINGLE_HEADER    *SingleHeader;
  REPEATING_HEADER *RepeatingHeader;
  VA_LIST Marker;
  CONST UINT8      *Cert;
  EFI_STATUS Status;
  UINT8            *Data;
  UINT8            *Position;

  Status = EFI_SUCCESS;

  //
  // compute total size first, for UINT32 range check, and allocation
  //
  DataSize = sizeof *SingleHeader;
  VA_START (Marker, CertType);
  for (Cert = VA_ARG (Marker, CONST UINT8 *);
       Cert != NULL;
       Cert = VA_ARG (Marker, CONST UINT8 *)) {
    UINTN CertSize;

    CertSize = VA_ARG (Marker, UINTN);
    (VOID)VA_ARG (Marker, CONST EFI_GUID *);

    if (CertSize == 0 ||
        CertSize > MAX_UINT32 - sizeof *RepeatingHeader ||
        DataSize > MAX_UINT32 - sizeof *RepeatingHeader - CertSize) {
      Status = EFI_INVALID_PARAMETER;
      break;
    }
    DataSize += sizeof *RepeatingHeader + CertSize;
  }
  VA_END (Marker);

  if (DataSize == sizeof *SingleHeader) {
    Status = EFI_INVALID_PARAMETER;
  }
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: Invalid certificate parameters\n"));
    goto Out;
  }

  Data = AllocatePool (DataSize);
  if (Data == NULL) {
    Status = EFI_OUT_OF_RESOURCES;
    goto Out;
  }

  Position = Data;

  SingleHeader = (SINGLE_HEADER *)Position;
  Status = gRT->GetTime (&SingleHeader->TimeStamp, NULL);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_INFO, "EnrollDefaultKeys: GetTime failed\n"));
    // Fill in dummy values
    SingleHeader->TimeStamp.Year       = 2018;
    SingleHeader->TimeStamp.Month      = 1;
    SingleHeader->TimeStamp.Day        = 1;
    SingleHeader->TimeStamp.Hour       = 0;
    SingleHeader->TimeStamp.Minute     = 0;
    SingleHeader->TimeStamp.Second     = 0;
    Status = EFI_SUCCESS;
  }
  SingleHeader->TimeStamp.Pad1       = 0;
  SingleHeader->TimeStamp.Nanosecond = 0;
  SingleHeader->TimeStamp.TimeZone   = 0;
  SingleHeader->TimeStamp.Daylight   = 0;
  SingleHeader->TimeStamp.Pad2       = 0;

  //
  // This looks like a bug in edk2. According to the UEFI specification,
  // dwLength is "The length of the entire certificate, including the length of
  // the header, in bytes". That shouldn't stop right after CertType -- it
  // should include everything below it.
  //
  SingleHeader->dwLength         = sizeof *SingleHeader - sizeof SingleHeader->TimeStamp;
  SingleHeader->wRevision        = 0x0200;
  SingleHeader->wCertificateType = WIN_CERT_TYPE_EFI_GUID;
  CopyGuid (&SingleHeader->CertType, &gEfiCertPkcs7Guid);
  Position += sizeof *SingleHeader;

  VA_START (Marker, CertType);
  for (Cert = VA_ARG (Marker, CONST UINT8 *);
       Cert != NULL;
       Cert = VA_ARG (Marker, CONST UINT8 *)) {
    UINTN CertSize;
    CONST EFI_GUID   *OwnerGuid;

    CertSize  = VA_ARG (Marker, UINTN);
    OwnerGuid = VA_ARG (Marker, CONST EFI_GUID *);

    RepeatingHeader = (REPEATING_HEADER *)Position;
    CopyGuid (&RepeatingHeader->SignatureType, CertType);
    RepeatingHeader->SignatureListSize   =
      (UINT32)(sizeof *RepeatingHeader + CertSize);
    RepeatingHeader->SignatureHeaderSize = 0;
    RepeatingHeader->SignatureSize       =
      (UINT32)(sizeof RepeatingHeader->SignatureOwner + CertSize);
    CopyGuid (&RepeatingHeader->SignatureOwner, OwnerGuid);
    Position += sizeof *RepeatingHeader;

    CopyMem (Position, Cert, CertSize);
    Position += CertSize;
  }
  VA_END (Marker);

  ASSERT (Data + DataSize == Position);

  Status = gRT->SetVariable (VariableName, VendorGuid,
           (EFI_VARIABLE_NON_VOLATILE |
            EFI_VARIABLE_RUNTIME_ACCESS |
            EFI_VARIABLE_BOOTSERVICE_ACCESS |
            EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS),
           DataSize, Data);

  FreePool (Data);

Out:
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: %a(\"%s\", %g): %r\n", __func__, VariableName,
      VendorGuid, Status));
  }
  return Status;
}

/**
  Build a signature-list payload and store it in a volatile default variable.

  @param[in] DefaultName  The name of the default variable to write.
  @param[in] CertType     The GUID determining the type of all certificates.
  @param[in] ...          A NULL-terminated list of certificate triplets.
**/
STATIC
VOID
EFIAPI
ProvisionSigListDefault (
  IN CHAR16    *DefaultName,
  IN EFI_GUID  *CertType,
  ...
  )
{
  UINTN             DataSize;
  REPEATING_HEADER  *RepeatingHeader;
  VA_LIST           Marker;
  CONST UINT8       *Cert;
  EFI_STATUS        Status;
  UINT8             *Data;
  UINT8             *Position;

  DataSize = 0;
  VA_START (Marker, CertType);
  for (Cert = VA_ARG (Marker, CONST UINT8 *);
       Cert != NULL;
       Cert = VA_ARG (Marker, CONST UINT8 *)) {
    UINTN  CertSize;

    CertSize = VA_ARG (Marker, UINTN);
    (VOID)VA_ARG (Marker, CONST EFI_GUID *);

    if ((CertSize == 0) ||
        (CertSize > MAX_UINT32 - sizeof *RepeatingHeader) ||
        (DataSize > MAX_UINT32 - sizeof *RepeatingHeader - CertSize)) {
      VA_END (Marker);
      return;
    }

    DataSize += sizeof *RepeatingHeader + CertSize;
  }
  VA_END (Marker);

  if (DataSize == 0) {
    return;
  }

  Data = AllocatePool (DataSize);
  if (Data == NULL) {
    return;
  }

  Position = Data;
  VA_START (Marker, CertType);
  for (Cert = VA_ARG (Marker, CONST UINT8 *);
       Cert != NULL;
       Cert = VA_ARG (Marker, CONST UINT8 *)) {
    UINTN           CertSize;
    CONST EFI_GUID  *OwnerGuid;

    CertSize  = VA_ARG (Marker, UINTN);
    OwnerGuid = VA_ARG (Marker, CONST EFI_GUID *);

    RepeatingHeader = (REPEATING_HEADER *)Position;
    CopyGuid (&RepeatingHeader->SignatureType, CertType);
    RepeatingHeader->SignatureListSize   = (UINT32)(sizeof *RepeatingHeader + CertSize);
    RepeatingHeader->SignatureHeaderSize = 0;
    RepeatingHeader->SignatureSize       = (UINT32)(sizeof RepeatingHeader->SignatureOwner + CertSize);
    CopyGuid (&RepeatingHeader->SignatureOwner, OwnerGuid);
    Position += sizeof *RepeatingHeader;

    CopyMem (Position, Cert, CertSize);
    Position += CertSize;
  }
  VA_END (Marker);

  Status = gRT->SetVariable (
                  DefaultName,
                  &gEfiGlobalVariableGuid,
                  EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
                  DataSize,
                  Data
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: SetVariable(\"%s\"): %r\n", DefaultName, Status));
  }

  FreePool (Data);
}

/**
  Store the signature-list portion of an authenticated dbx update as dbxDefault.

  @param[in] Blob       The authenticated payload.
  @param[in] BlobSize   Size of Blob in bytes.
  @param[in] Append     Filtered signature lists to append to the baseline.
  @param[in] AppendSize Size of Append in bytes.
**/
STATIC
VOID
EFIAPI
ProvisionDbxDefaultFromAuthPayload (
  IN UINT8  *Blob,
  IN UINTN  BlobSize,
  IN UINT8  *Append,
  IN UINTN  AppendSize
  )
{
  SINGLE_HEADER  *Header;
  UINTN          DescriptorSize;
  UINTN          DataSize;
  UINT8          *Data;
  EFI_STATUS     Status;

  if ((Blob == NULL) || (BlobSize <= sizeof (SINGLE_HEADER))) {
    return;
  }

  Header         = (SINGLE_HEADER *)Blob;
  DescriptorSize = OFFSET_OF (SINGLE_HEADER, dwLength) + Header->dwLength;
  if ((DescriptorSize >= BlobSize) ||
      (DescriptorSize < OFFSET_OF (SINGLE_HEADER, dwLength))) {
    return;
  }

  DataSize = BlobSize - DescriptorSize;
  if (AppendSize > MAX_UINTN - DataSize) {
    return;
  }

  Data = AllocatePool (DataSize + AppendSize);
  if (Data == NULL) {
    return;
  }

  CopyMem (Data, Blob + DescriptorSize, DataSize);
  CopyMem (Data + DataSize, Append, AppendSize);

  // Publish the complete default so a failed append cannot expose a partial set.
  Status = gRT->SetVariable (
                  EFI_DBX_DEFAULT_VARIABLE_NAME,
                  &gEfiGlobalVariableGuid,
                  EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
                  DataSize + AppendSize,
                  Data
                  );
  FreePool (Data);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: SetVariable(\"%s\"): %r\n", EFI_DBX_DEFAULT_VARIABLE_NAME, Status));
  }
}

/**
  Publish default key reference variables from the firmware-embedded key set.
**/
STATIC
VOID
EFIAPI
ProvisionKeyDefaults (
  VOID
  )
{
  EFI_STATUS  Status;
  UINT8       *DbVale;
  UINTN       DbValeSize;
  UINT8       *DbMicrosoftUefi2011;
  UINTN       DbMicrosoftUefi2011Size;
  UINT8       *DbMicrosoftUefi2023;
  UINTN       DbMicrosoftUefi2023Size;
  UINT8       *DbMicrosoftWin2011;
  UINTN       DbMicrosoftWin2011Size;
  UINT8       *DbMicrosoftWinuefi2023;
  UINTN       DbMicrosoftWinuefi2023Size;
  UINT8       *DbMicrosoftOptionRom2023;
  UINTN       DbMicrosoftOptionRom2023Size;
  UINT8       *DbxMicrosoftBaseline;
  UINTN       DbxMicrosoftBaselineSize;
  UINT8       *DbxMicrosoftUpdate;
  UINTN       DbxMicrosoftUpdateSize;
  UINT8       *KekMicrosoft2011;
  UINTN       KekMicrosoft2011Size;
  UINT8       *KekMicrosoft2023;
  UINTN       KekMicrosoft2023Size;
  UINT8       *PkMicrosoftOem2023;
  UINTN       PkMicrosoftOem2023Size;

  DbVale                  = NULL;
  DbMicrosoftUefi2011      = NULL;
  DbMicrosoftUefi2023      = NULL;
  DbMicrosoftWin2011       = NULL;
  DbMicrosoftWinuefi2023   = NULL;
  DbMicrosoftOptionRom2023 = NULL;
  DbxMicrosoftBaseline     = NULL;
  DbxMicrosoftUpdate       = NULL;
  KekMicrosoft2011         = NULL;
  KekMicrosoft2023         = NULL;
  PkMicrosoftOem2023       = NULL;

  Status = GetSectionFromAnyFv (&gMicrosoftPkOem2023Guid, EFI_SECTION_RAW, 0, (VOID **)&PkMicrosoftOem2023, &PkMicrosoftOem2023Size);
  if (!EFI_ERROR (Status)) {
    ProvisionSigListDefault (
      EFI_PK_DEFAULT_VARIABLE_NAME,
      &gEfiCertX509Guid,
      PkMicrosoftOem2023,
      PkMicrosoftOem2023Size,
      &gMicrosoftVendorGuid,
      NULL
      );
  }

  if (PkMicrosoftOem2023 != NULL) {
    FreePool (PkMicrosoftOem2023);
  }

  Status  = GetSectionFromAnyFv (&gMicrosoftKek2011Guid, EFI_SECTION_RAW, 0, (VOID **)&KekMicrosoft2011, &KekMicrosoft2011Size);
  Status |= GetSectionFromAnyFv (&gMicrosoftKek2023Guid, EFI_SECTION_RAW, 0, (VOID **)&KekMicrosoft2023, &KekMicrosoft2023Size);
  if (!EFI_ERROR (Status)) {
    ProvisionSigListDefault (
      EFI_KEK_DEFAULT_VARIABLE_NAME,
      &gEfiCertX509Guid,
      KekMicrosoft2011,
      KekMicrosoft2011Size,
      &gMicrosoftVendorGuid,
      KekMicrosoft2023,
      KekMicrosoft2023Size,
      &gMicrosoftVendorGuid,
      NULL
      );
  }

  if (KekMicrosoft2011 != NULL) {
    FreePool (KekMicrosoft2011);
  }

  if (KekMicrosoft2023 != NULL) {
    FreePool (KekMicrosoft2023);
  }

  Status  = GetSectionFromAnyFv (&gValeDbGuid, EFI_SECTION_RAW, 0, (VOID **)&DbVale, &DbValeSize);
  Status |= GetSectionFromAnyFv (&gMicrosoftDbUefi2011Guid, EFI_SECTION_RAW, 0, (VOID **)&DbMicrosoftUefi2011, &DbMicrosoftUefi2011Size);
  Status |= GetSectionFromAnyFv (&gMicrosoftDbUefi2023Guid, EFI_SECTION_RAW, 0, (VOID **)&DbMicrosoftUefi2023, &DbMicrosoftUefi2023Size);
  Status |= GetSectionFromAnyFv (&gMicrosoftDbWin2011Guid, EFI_SECTION_RAW, 0, (VOID **)&DbMicrosoftWin2011, &DbMicrosoftWin2011Size);
  Status |= GetSectionFromAnyFv (&gMicrosoftDbWinUefi2023Guid, EFI_SECTION_RAW, 0, (VOID **)&DbMicrosoftWinuefi2023, &DbMicrosoftWinuefi2023Size);
  Status |= GetSectionFromAnyFv (&gMicrosoftDbOptionRom2023Guid, EFI_SECTION_RAW, 0, (VOID **)&DbMicrosoftOptionRom2023, &DbMicrosoftOptionRom2023Size);
  if (!EFI_ERROR (Status)) {
    ProvisionSigListDefault (
      EFI_DB_DEFAULT_VARIABLE_NAME,
      &gEfiCertX509Guid,
      DbVale,
      DbValeSize,
      &gValeDbGuid,
      DbMicrosoftUefi2011,
      DbMicrosoftUefi2011Size,
      &gMicrosoftVendorGuid,
      DbMicrosoftUefi2023,
      DbMicrosoftUefi2023Size,
      &gMicrosoftVendorGuid,
      DbMicrosoftWin2011,
      DbMicrosoftWin2011Size,
      &gMicrosoftVendorGuid,
      DbMicrosoftWinuefi2023,
      DbMicrosoftWinuefi2023Size,
      &gMicrosoftVendorGuid,
      DbMicrosoftOptionRom2023,
      DbMicrosoftOptionRom2023Size,
      &gMicrosoftVendorGuid,
      NULL
      );
  }

  if (DbVale != NULL) {
    FreePool (DbVale);
  }

  if (DbMicrosoftUefi2011 != NULL) {
    FreePool (DbMicrosoftUefi2011);
  }

  if (DbMicrosoftUefi2023 != NULL) {
    FreePool (DbMicrosoftUefi2023);
  }

  if (DbMicrosoftWin2011 != NULL) {
    FreePool (DbMicrosoftWin2011);
  }

  if (DbMicrosoftWinuefi2023 != NULL) {
    FreePool (DbMicrosoftWinuefi2023);
  }

  if (DbMicrosoftOptionRom2023 != NULL) {
    FreePool (DbMicrosoftOptionRom2023);
  }

  Status = GetSectionFromAnyFv (&gMicrosoftDbxBaselineGuid, EFI_SECTION_RAW, 0, (VOID **)&DbxMicrosoftBaseline, &DbxMicrosoftBaselineSize);
  if (!EFI_ERROR (Status)) {
    // Section 1 contains only signatures absent from the baseline, in update order.
    Status = GetSectionFromAnyFv (&gMicrosoftDbxUpdateGuid, EFI_SECTION_RAW, 1, (VOID **)&DbxMicrosoftUpdate, &DbxMicrosoftUpdateSize);
    if (!EFI_ERROR (Status)) {
      ProvisionDbxDefaultFromAuthPayload (
        DbxMicrosoftBaseline,
        DbxMicrosoftBaselineSize,
        DbxMicrosoftUpdate,
        DbxMicrosoftUpdateSize
        );
    }
  }

  if (DbxMicrosoftBaseline != NULL) {
    FreePool (DbxMicrosoftBaseline);
  }

  if (DbxMicrosoftUpdate != NULL) {
    FreePool (DbxMicrosoftUpdate);
  }
}

/**
  Read a UEFI variable into a caller-allocated buffer, enforcing an exact size.

  @param[in] VariableName  The name of the variable to read; passed to
                           gRT->GetVariable().

  @param[in] VendorGuid    The vendor (namespace) GUID of the variable to read;
                           passed to gRT->GetVariable().

  @param[out] Data         The caller-allocated buffer that is supposed to
                           receive the variable's contents. On error, the
                           contents of Data are indeterminate.

  @param[in] DataSize      The size in bytes that the caller requires the UEFI
                           variable to have. The caller is responsible for
                           providing room for DataSize bytes in Data.

  @param[in] AllowMissing  If FALSE, the variable is required to exist. If
                           TRUE, the variable is permitted to be missing.

  @retval EFI_SUCCESS           The UEFI variable exists, has the required size
                                (DataSize), and has been read into Data.

  @retval EFI_SUCCESS           The UEFI variable doesn't exist, and
                                AllowMissing is TRUE. DataSize bytes in Data
                                have been zeroed out.

  @retval EFI_NOT_FOUND         The UEFI variable doesn't exist, and
                                AllowMissing is FALSE.

  @retval EFI_BUFFER_TOO_SMALL  The UEFI variable exists, but its size is
                                greater than DataSize.

  @retval EFI_PROTOCOL_ERROR    The UEFI variable exists, but its size is
                                smaller than DataSize.

  @return                       Error codes propagated from gRT->GetVariable().

**/
STATIC
EFI_STATUS
EFIAPI
GetExact (
  IN CHAR16   *VariableName,
  IN EFI_GUID *VendorGuid,
  OUT VOID    *Data,
  IN UINTN DataSize,
  IN BOOLEAN AllowMissing
  )
{
  UINTN Size;
  EFI_STATUS Status;

  Size = DataSize;
  Status = gRT->GetVariable (VariableName, VendorGuid, NULL, &Size, Data);
  if (EFI_ERROR (Status)) {
    if (Status == EFI_NOT_FOUND && AllowMissing) {
      ZeroMem (Data, DataSize);
      return EFI_SUCCESS;
    }

    DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: GetVariable(\"%s\", %g): %r\n", VariableName,
      VendorGuid, Status));
    return Status;
  }

  if (Size != DataSize) {
    DEBUG ((DEBUG_INFO, "EnrollDefaultKeys: GetVariable(\"%s\", %g): expected size 0x%Lx, "
      "got 0x%Lx\n", VariableName, VendorGuid, (UINT64)DataSize, (UINT64)Size));
    return EFI_PROTOCOL_ERROR;
  }

  return EFI_SUCCESS;
}

/**
  Populate a SETTINGS structure from the underlying UEFI variables.

  The following UEFI variables are standard variables:
  - L"SetupMode"  (EFI_SETUP_MODE_NAME)
  - L"SecureBoot" (EFI_SECURE_BOOT_MODE_NAME)
  - L"VendorKeys" (EFI_VENDOR_KEYS_VARIABLE_NAME)

  The following UEFI variables are edk2 extensions:
  - L"SecureBootEnable" (EFI_SECURE_BOOT_ENABLE_NAME)
  - L"CustomMode"       (EFI_CUSTOM_MODE_NAME)

  The L"SecureBootEnable" UEFI variable is permitted to be missing, in which
  case the corresponding field in the SETTINGS object will be zeroed out. The
  rest of the covered UEFI variables are required to exist; otherwise, the
  function will fail.

  @param[out] Settings      The SETTINGS object to fill.
  @param[in]  AllowMissing  If FALSE, the required variables must exist; if
                            TRUE, the function can succeed even if some
                            variables are missing.

  @retval EFI_SUCCESS       Settings has been populated.

  @return                  Error codes propagated from the GetExact() function. The
                           contents of Settings are indeterminate.
**/
STATIC
EFI_STATUS
EFIAPI
GetSettings (
  OUT SETTINGS *Settings,
  BOOLEAN AllowMissing
  )
{
  EFI_STATUS Status;

  ZeroMem (Settings, sizeof(SETTINGS));

  Status = GetExact (EFI_SETUP_MODE_NAME, &gEfiGlobalVariableGuid,
         &Settings->SetupMode, sizeof Settings->SetupMode, AllowMissing);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = GetExact (EFI_SECURE_BOOT_MODE_NAME, &gEfiGlobalVariableGuid,
         &Settings->SecureBoot, sizeof Settings->SecureBoot, AllowMissing);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = GetExact (EFI_SECURE_BOOT_ENABLE_NAME,
         &gEfiSecureBootEnableDisableGuid, &Settings->SecureBootEnable,
         sizeof Settings->SecureBootEnable, AllowMissing);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = GetExact (EFI_CUSTOM_MODE_NAME, &gEfiCustomModeEnableGuid,
         &Settings->CustomMode, sizeof Settings->CustomMode, AllowMissing);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = GetExact (EFI_VENDOR_KEYS_VARIABLE_NAME, &gEfiGlobalVariableGuid,
         &Settings->VendorKeys, sizeof Settings->VendorKeys, AllowMissing);
  return Status;
}

/**

  Print the contents of a SETTINGS structure to the UEFI console.

  @param[in] Settings  The SETTINGS object to print the contents of.

**/
STATIC
VOID
EFIAPI
PrintSettings (
  IN CONST SETTINGS *Settings
  )
{
  DEBUG ((DEBUG_INFO, "EnrollDefaultKeys: SetupMode=%d SecureBoot=%d SecureBootEnable=%d "
    "CustomMode=%d VendorKeys=%d\n", Settings->SetupMode, Settings->SecureBoot,
    Settings->SecureBootEnable, Settings->CustomMode, Settings->VendorKeys));
}

/**
  Install SecureBoot certificates once the VariableDriver is running.

  @param[in]  Event     Event whose notification function is being invoked
  @param[in]  Context   Pointer to the notification function's context
**/
VOID
EFIAPI
EnrollDefaultKeys (
  IN EFI_EVENT                      Event,
  IN VOID                           *Context
  )
{
  EFI_STATUS  Status;
  EFI_STATUS  EnrollmentStatus;
  BOOLEAN     PkAttempted = FALSE;
  VOID        *Protocol;
  SETTINGS Settings;

  UINT8 *DbVale = NULL;
  UINTN DbValeSize;
  UINT8 *DbMicrosoftUefi2011 = 0;
  UINTN DbMicrosoftUefi2011Size;
  UINT8 *DbMicrosoftUefi2023 = 0;
  UINTN DbMicrosoftUefi2023Size;
  UINT8 *DbMicrosoftWin2011 = 0;
  UINTN DbMicrosoftWin2011Size;
  UINT8 *DbMicrosoftWinuefi2023 = 0;
  UINTN DbMicrosoftWinuefi2023Size;
  UINT8 *DbMicrosoftOptionRom2023 = 0;
  UINTN DbMicrosoftOptionRom2023Size;
  UINT8 *DbxMicrosoftBaseline = 0;
  UINTN DbxMicrosoftBaselineSize;
  UINT8 *DbxMicrosoftUpdate = 0;
  UINTN DbxMicrosoftUpdateSize;
  UINT8 *KekMicrosoft2011 = 0;
  UINTN KekMicrosoft2011Size;
  UINT8 *KekMicrosoft2023 = 0;
  UINTN KekMicrosoft2023Size;
  UINT8 *PkMicrosoftOem2023 = 0;
  UINTN PkMicrosoftOem2023Size;
  UINT8 CustomKeys;
  UINTN CustomKeysSize;

  Status = gBS->LocateProtocol (&gEfiVariableWriteArchProtocolGuid, NULL, (VOID **)&Protocol);
  if (EFI_ERROR (Status)) {
    return;
  }

  CustomKeysSize = sizeof (CustomKeys);
  Status = gRT->GetVariable (ASS_CUSTOM_KEYS_NAME, &gEfiCustomModeEnableGuid, NULL,
                  &CustomKeysSize, &CustomKeys);
  if (!EFI_ERROR (Status)) {
    DEBUG ((DEBUG_INFO, "EnrollDefaultKeys: ASS serves the default keys\n"));
    //
    // Without SecureBootEnable, Secure Boot is on whatever the default is.
    //
    if ((CustomKeys == 0) &&
        (GetExact (EFI_SECURE_BOOT_ENABLE_NAME, &gEfiSecureBootEnableDisableGuid,
           &Settings.SecureBootEnable, sizeof Settings.SecureBootEnable, FALSE) == EFI_NOT_FOUND)) {
      Settings.SecureBootEnable = FixedPcdGetBool (PcdDefaultSecureBootEnable) ?
                                  SECURE_BOOT_ENABLE : SECURE_BOOT_DISABLE;
      Status = gRT->SetVariable (EFI_SECURE_BOOT_ENABLE_NAME, &gEfiSecureBootEnableDisableGuid,
               EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS,
               sizeof Settings.SecureBootEnable, &Settings.SecureBootEnable);
      if (EFI_ERROR (Status)) {
        DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: SetVariable(\"%s\", %g): %r\n", EFI_SECURE_BOOT_ENABLE_NAME,
          &gEfiSecureBootEnableDisableGuid, Status));
      }
    }

    return;
  }

  if (Status != EFI_NOT_FOUND) {
    DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: GetVariable(\"%s\"): %r\n", ASS_CUSTOM_KEYS_NAME, Status));
    return;
  }

  ProvisionKeyDefaults ();

  Status = GetSettings (&Settings, TRUE);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: Failed to get current settings\n"));
    return;
  }

  if (Settings.SetupMode != SETUP_MODE) {
    DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: already in User Mode\n"));
    return;
  }
  Status = GetSectionFromAnyFv (&gMicrosoftDbxBaselineGuid, EFI_SECTION_RAW, 0, (VOID **)&DbxMicrosoftBaseline, &DbxMicrosoftBaselineSize);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: DBX baseline unavailable: %r\n", Status));
    return;
  }

  PrintSettings (&Settings);

  if (Settings.CustomMode != CUSTOM_SECURE_BOOT_MODE) {
    Settings.CustomMode = CUSTOM_SECURE_BOOT_MODE;
    Status = gRT->SetVariable (EFI_CUSTOM_MODE_NAME, &gEfiCustomModeEnableGuid,
             (EFI_VARIABLE_NON_VOLATILE |
              EFI_VARIABLE_BOOTSERVICE_ACCESS),
             sizeof Settings.CustomMode, &Settings.CustomMode);
    if (EFI_ERROR (Status)) {
      DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: SetVariable(\"%s\", %g): %r\n", EFI_CUSTOM_MODE_NAME,
        &gEfiCustomModeEnableGuid, Status));
      FreePool (DbxMicrosoftBaseline);
      return;
    }
  }

  Status = GetSectionFromAnyFv (&gValeDbGuid, EFI_SECTION_RAW, 0, (VOID **)&DbVale, &DbValeSize);
  if (EFI_ERROR (Status)) {
    goto FreeKeys;
  }
  Status = GetSectionFromAnyFv(&gMicrosoftDbUefi2011Guid, EFI_SECTION_RAW, 0, (void **)&DbMicrosoftUefi2011, &DbMicrosoftUefi2011Size);
  if (EFI_ERROR (Status)) {
    goto FreeKeys;
  }
  Status = GetSectionFromAnyFv(&gMicrosoftDbUefi2023Guid, EFI_SECTION_RAW, 0, (void **)&DbMicrosoftUefi2023, &DbMicrosoftUefi2023Size);
  if (EFI_ERROR (Status)) {
    goto FreeKeys;
  }
  Status = GetSectionFromAnyFv(&gMicrosoftDbWin2011Guid, EFI_SECTION_RAW, 0, (void **)&DbMicrosoftWin2011, &DbMicrosoftWin2011Size);
  if (EFI_ERROR (Status)) {
    goto FreeKeys;
  }
  Status = GetSectionFromAnyFv(&gMicrosoftDbWinUefi2023Guid, EFI_SECTION_RAW, 0, (void **)&DbMicrosoftWinuefi2023, &DbMicrosoftWinuefi2023Size);
  if (EFI_ERROR (Status)) {
    goto FreeKeys;
  }
  Status = GetSectionFromAnyFv(&gMicrosoftDbOptionRom2023Guid, EFI_SECTION_RAW, 0, (void **)&DbMicrosoftOptionRom2023, &DbMicrosoftOptionRom2023Size);
  if (EFI_ERROR (Status)) {
    goto FreeKeys;
  }
  Status = GetSectionFromAnyFv(&gMicrosoftDbxUpdateGuid, EFI_SECTION_RAW, 0, (void **)&DbxMicrosoftUpdate, &DbxMicrosoftUpdateSize);
  if (EFI_ERROR (Status)) {
    goto FreeKeys;
  }
  Status = GetSectionFromAnyFv(&gMicrosoftKek2011Guid, EFI_SECTION_RAW, 0, (void **)&KekMicrosoft2011, &KekMicrosoft2011Size);
  if (EFI_ERROR (Status)) {
    goto FreeKeys;
  }
  Status = GetSectionFromAnyFv(&gMicrosoftKek2023Guid, EFI_SECTION_RAW, 0, (void **)&KekMicrosoft2023, &KekMicrosoft2023Size);
  if (EFI_ERROR (Status)) {
    goto FreeKeys;
  }
  Status = GetSectionFromAnyFv(&gMicrosoftPkOem2023Guid, EFI_SECTION_RAW, 0, (void **)&PkMicrosoftOem2023, &PkMicrosoftOem2023Size);
  if (EFI_ERROR (Status)) {
    goto FreeKeys;
  }

  Status = gRT->SetVariable (EFI_IMAGE_SECURITY_DATABASE1, &gEfiImageSecurityDatabaseGuid,
           (EFI_VARIABLE_NON_VOLATILE |
            EFI_VARIABLE_RUNTIME_ACCESS |
            EFI_VARIABLE_BOOTSERVICE_ACCESS |
            EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS),
            DbxMicrosoftBaselineSize, DbxMicrosoftBaseline);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: DBX baseline enrollment failed: %r\n", Status));
    goto FreeKeys;
  }

  // Preserve older revocations; authenticated append also removes duplicates.
  Status = gRT->SetVariable (
                  EFI_IMAGE_SECURITY_DATABASE1,
                  &gEfiImageSecurityDatabaseGuid,
                  EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_RUNTIME_ACCESS |
                  EFI_VARIABLE_BOOTSERVICE_ACCESS |
                  EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS |
                  EFI_VARIABLE_APPEND_WRITE,
                  DbxMicrosoftUpdateSize,
                  DbxMicrosoftUpdate
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: DBX append failed: %r\n", Status));
    goto FreeKeys;
  }

  Status = EnrollListOfCerts (
    EFI_IMAGE_SECURITY_DATABASE,
    &gEfiImageSecurityDatabaseGuid,
    &gEfiCertX509Guid,
    DbVale,                 DbValeSize,                 &gValeDbGuid,
    DbMicrosoftUefi2011,    DbMicrosoftUefi2011Size,    &gMicrosoftVendorGuid,
    DbMicrosoftUefi2023,    DbMicrosoftUefi2023Size,    &gMicrosoftVendorGuid,
    DbMicrosoftWin2011,     DbMicrosoftWin2011Size,     &gMicrosoftVendorGuid,
    DbMicrosoftWinuefi2023, DbMicrosoftWinuefi2023Size, &gMicrosoftVendorGuid,
    DbMicrosoftOptionRom2023, DbMicrosoftOptionRom2023Size, &gMicrosoftVendorGuid,
    NULL);
  if (EFI_ERROR (Status)) {
    goto FreeKeys;
  }

  Status = EnrollListOfCerts (
    EFI_KEY_EXCHANGE_KEY_NAME,
    &gEfiGlobalVariableGuid,
    &gEfiCertX509Guid,
    KekMicrosoft2011, KekMicrosoft2011Size, &gMicrosoftVendorGuid,
    KekMicrosoft2023, KekMicrosoft2023Size, &gMicrosoftVendorGuid,
    NULL);
  if (EFI_ERROR (Status)) {
    goto FreeKeys;
  }

  PkAttempted = TRUE;
  Status = EnrollListOfCerts (
    EFI_PLATFORM_KEY_NAME,
    &gEfiGlobalVariableGuid,
    &gEfiCertX509Guid,
    PkMicrosoftOem2023, PkMicrosoftOem2023Size, &gMicrosoftVendorGuid,
    NULL);
  if (EFI_ERROR (Status)) {
    goto FreeKeys;
  }

FreeKeys:
  if (DbVale != NULL) {
    FreePool (DbVale);
  }
  EnrollmentStatus = Status;
  if (DbMicrosoftUefi2011 != NULL) {
    FreePool (DbMicrosoftUefi2011);
  }

  if (DbMicrosoftUefi2023 != NULL) {
    FreePool (DbMicrosoftUefi2023);
  }

  if (DbMicrosoftWin2011 != NULL) {
    FreePool (DbMicrosoftWin2011);
  }

  if (DbMicrosoftWinuefi2023 != NULL) {
    FreePool (DbMicrosoftWinuefi2023);
  }

  if (DbMicrosoftOptionRom2023 != NULL) {
    FreePool (DbMicrosoftOptionRom2023);
  }

  FreePool (DbxMicrosoftBaseline);
  if (DbxMicrosoftUpdate != NULL) {
    FreePool (DbxMicrosoftUpdate);
  }

  if (KekMicrosoft2011 != NULL) {
    FreePool (KekMicrosoft2011);
  }

  if (KekMicrosoft2023 != NULL) {
    FreePool (KekMicrosoft2023);
  }

  if (PkMicrosoftOem2023 != NULL) {
    FreePool (PkMicrosoftOem2023);
  }

  Settings.CustomMode = STANDARD_SECURE_BOOT_MODE;
  Status = gRT->SetVariable (EFI_CUSTOM_MODE_NAME, &gEfiCustomModeEnableGuid,
           EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS,
           sizeof Settings.CustomMode, &Settings.CustomMode);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: SetVariable(\"%s\", %g): %r\n", EFI_CUSTOM_MODE_NAME,
      &gEfiCustomModeEnableGuid, Status));
    if (!EFI_ERROR (EnrollmentStatus)) {
      EnrollmentStatus = Status;
    }
  }

  //
  // PK enrollment can enable enforcement even when a later operation fails.
  // Keep automatic provisioning separate from the user enable/disable policy.
  // Attempt both policy writes even if enrollment or mode restoration failed.
  //
  Settings.SecureBootEnable = !EFI_ERROR (EnrollmentStatus) &&
                              FixedPcdGetBool (PcdDefaultSecureBootEnable) ?
                              SECURE_BOOT_ENABLE : SECURE_BOOT_DISABLE;
  Status = gRT->SetVariable (EFI_SECURE_BOOT_ENABLE_NAME, &gEfiSecureBootEnableDisableGuid,
           EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS,
           sizeof Settings.SecureBootEnable, &Settings.SecureBootEnable);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: SetVariable(\"%s\", %g): %r\n", EFI_SECURE_BOOT_ENABLE_NAME,
      &gEfiSecureBootEnableDisableGuid, Status));
    if (!EFI_ERROR (EnrollmentStatus)) {
      EnrollmentStatus = Status;
    }
  }

  Settings.SecureBoot = Settings.SecureBootEnable;
  Status = gRT->SetVariable (EFI_SECURE_BOOT_MODE_NAME, &gEfiGlobalVariableGuid,
           EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
           sizeof Settings.SecureBoot, &Settings.SecureBoot);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: SetVariable(\"%s\", %g): %r\n", EFI_SECURE_BOOT_MODE_NAME,
      &gEfiGlobalVariableGuid, Status));
    if (!EFI_ERROR (EnrollmentStatus)) {
      EnrollmentStatus = Status;
    }
  }

  if (EFI_ERROR (EnrollmentStatus)) {
    goto EnrollmentFailed;
  }

  EnrollmentStatus = GetSettings (&Settings, FALSE);
  if (EFI_ERROR (EnrollmentStatus)) {
    goto EnrollmentFailed;
  }

  //
  // Final sanity check:
  //
  //                                 [SetupMode]
  //                        (read-only, standardized by UEFI)
  //                                /                \_
  //                               0               1, default
  //                              /                    \_
  //                      PK enrolled                   no PK enrolled yet,
  //              (this is called "User Mode")          PK enrollment possible
  //                             |
  //                             |
  //                     [SecureBootEnable]
  //         (read-write, edk2-specific, boot service only)
  //                /                           \_
  //               0                         1, default
  //              /                               \_
  //       [SecureBoot]=0                     [SecureBoot]=1
  // (read-only, standardized by UEFI)  (read-only, standardized by UEFI)
  //     images are not verified         images are verified, platform is
  //                                      operating in Secure Boot mode
  //                                                 |
  //                                                 |
  //                                           [CustomMode]
  //                          (read-write, edk2-specific, boot service only)
  //                                /                           \_
  //                          0, default                         1
  //                              /                               \_
  //                      PK, KEK, db, dbx                PK, KEK, db, dbx
  //                    updates are verified          updates are not verified
  //

  PrintSettings (&Settings);

  if (Settings.SetupMode != 0 ||
      Settings.SecureBoot != FixedPcdGetBool (PcdDefaultSecureBootEnable) ||
      Settings.SecureBootEnable != FixedPcdGetBool (PcdDefaultSecureBootEnable) ||
      Settings.CustomMode != 0) {
    DEBUG ((DEBUG_ERROR, "EnrollDefaultKeys: unexpected provisioning state\n"));
    EnrollmentStatus = EFI_DEVICE_ERROR;
    goto EnrollmentFailed;
  }

  DEBUG ((DEBUG_INFO, "EnrollDefaultKeys: keys provisioned, SecureBoot=%u\n", Settings.SecureBoot));
  if (FixedPcdGetBool (PcdDefaultSecureBootEnable)) {
    // Restart before loading external images so PCR7 measures the enrolled policy.
    gRT->ResetSystem (EfiResetCold, EFI_SUCCESS, 0, NULL);
    CpuDeadLoop ();
  }

  return;

EnrollmentFailed:
  if (PkAttempted) {
    UINTN  PkSize;

    // EnrollListOfCerts can fail before writing PK. Only continue if the
    // variable service confirms that no PK was committed.
    PkSize = 0;
    Status = gRT->GetVariable (EFI_PLATFORM_KEY_NAME, &gEfiGlobalVariableGuid, NULL, &PkSize, NULL);
    if (Status == EFI_NOT_FOUND) {
      return;
    }

    gRT->ResetSystem (EfiResetShutdown, EnrollmentStatus, 0, NULL);
    CpuDeadLoop ();
  }
}

EFI_STATUS
EFIAPI
DriverEntry (
  IN EFI_HANDLE ImageHandle,
  IN EFI_SYSTEM_TABLE            *SystemTable
  )
{
  VOID *Registration;

  DEBUG ((DEBUG_INFO, "EnrollDefaultKeys hook\n"));

  //
  // Create event callback, because we need access variable on SecureBootPolicyVariable
  // We should use VariableWriteArch instead of VariableArch, because Variable driver
  // may update SecureBoot value based on last setting.
  //
  EfiCreateProtocolNotifyEvent (
    &gEfiVariableWriteArchProtocolGuid,
    TPL_CALLBACK,
    EnrollDefaultKeys,
    NULL,
    &Registration);

  return EFI_SUCCESS;
}
