/** @file
  Hand firmware updates to ASS, and keep the image in memory until it is done.

  Copyright (c) 2026, Star Labs Systems. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include <PiDxe.h>
#include <Guid/WinCertificate.h>
#include <Guid/ImageAuthentication.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/CorebootCapsuleLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/CorebootAssMailbox.h>

STATIC COREBOOT_ASS_MAILBOX_PROTOCOL  *mAss;
STATIC EFI_PHYSICAL_ADDRESS           mSource;
STATIC UINTN                          mSourcePages;
STATIC UINT32                         mTransaction;
STATIC UINT32                         mFlashSize;
STATIC UINT32                         mBlockSize;

/**
  Send one request to ASS.

  @param[in]      Command  The mailbox command.
  @param[in, out] Params   The parameters, replaced by the answer.
  @param[in]      Size     The size of Params in bytes.

  @retval EFI_SUCCESS  ASS carried out the request.
  @retval Others       There is no mailbox, or ASS refused the request.
**/
STATIC
EFI_STATUS
Send (
  IN     UINT32  Command,
  IN OUT VOID    *Params,
  IN     UINTN   Size
  )
{
  EFI_STATUS  Status;

  if (mAss == NULL) {
    Status = gBS->LocateProtocol (&gCorebootAssMailboxProtocolGuid, NULL, (VOID **)&mAss);
    if (EFI_ERROR (Status)) {
      return Status;
    }
  }

  return mAss->Call (Command, Params, Size, NULL, 0);
}

/**
  Get the size of the flash and of the blocks that ASS programs.

  @param[out] FlashSize  The size of the flash in bytes.
  @param[out] BlockSize  The size of one block in bytes.

  @retval EFI_SUCCESS       Both sizes were returned.
  @retval EFI_DEVICE_ERROR  ASS returned sizes that cannot be used.
  @retval Others            ASS did not answer the request.
**/
EFI_STATUS
EFIAPI
CorebootCapsuleGeometry (
  OUT UINT32  *FlashSize,
  OUT UINT32  *BlockSize
  )
{
  COREBOOT_ASS_CAPSULE_GEOMETRY  Request;
  EFI_STATUS                     Status;

  if (mFlashSize == 0) {
    ZeroMem (&Request, sizeof (Request));
    Status = Send (COREBOOT_ASS_CAPSULE_INFO, &Request, sizeof (Request));
    if (EFI_ERROR (Status)) {
      return Status;
    }

    if ((Request.BlockSize != 65536) || (Request.FlashSize == 0) ||
        (Request.FlashSize % Request.BlockSize != 0) || (Request.FlashSize / Request.BlockSize > 512))
    {
      return EFI_DEVICE_ERROR;
    }

    mFlashSize = Request.FlashSize;
    mBlockSize = Request.BlockSize;
  }

  *FlashSize = mFlashSize;
  *BlockSize = mBlockSize;
  return EFI_SUCCESS;
}

/**
  End the open transaction, if there is one, and free the copy of the image.
**/
VOID
EFIAPI
CorebootCapsuleClose (
  VOID
  )
{
  if (mTransaction != 0) {
    Send (COREBOOT_ASS_CAPSULE_CLOSE, &mTransaction, sizeof (mTransaction));
    mTransaction = 0;
  }

  if (mSourcePages != 0) {
    gBS->FreePages (mSource, mSourcePages);
    mSource      = 0;
    mSourcePages = 0;
  }
}

/**
  Copy an image below 4 GiB and have ASS check its flash layout.  The caller has
  verified the PKCS#7 signature.  Success opens the transaction that
  CorebootCapsuleApply() uses.

  @param[in] Image  The image, starting with its authentication header.
  @param[in] Size   The size of the image in bytes.

  @retval EFI_SUCCESS             ASS accepted the image.
  @retval EFI_INVALID_PARAMETER   Image is NULL or too small.
  @retval EFI_SECURITY_VIOLATION  The authentication header is not valid.
  @retval EFI_BAD_BUFFER_SIZE     The payload does not fit this flash.
  @retval Others                  ASS refused the image, or memory ran out.
**/
EFI_STATUS
EFIAPI
CorebootCapsuleAuthenticate (
  IN EFI_FIRMWARE_IMAGE_AUTHENTICATION  *Image,
  IN UINTN                              Size
  )
{
  EFI_FIRMWARE_IMAGE_AUTHENTICATION  Authentication;
  COREBOOT_ASS_CAPSULE_START         Request;
  UINTN                              PayloadOffset, PayloadSize, SignedSize;
  UINT32                             FlashSize, BlockSize;
  EFI_PHYSICAL_ADDRESS               Address;
  EFI_STATUS                         Status;

  CorebootCapsuleClose ();
  if ((Image == NULL) || (Size < sizeof (Authentication))) {
    return EFI_INVALID_PARAMETER;
  }

  CopyMem (&Authentication, Image, sizeof (Authentication));
  if ((Authentication.AuthInfo.Hdr.dwLength <= OFFSET_OF (WIN_CERTIFICATE_UEFI_GUID, CertData)) ||
      (Authentication.AuthInfo.Hdr.dwLength > Size - sizeof (UINT64)) ||
      (Authentication.AuthInfo.Hdr.wRevision != 0x0200) ||
      (Authentication.AuthInfo.Hdr.wCertificateType != WIN_CERT_TYPE_EFI_GUID) ||
      !CompareGuid (&Authentication.AuthInfo.CertType, &gEfiCertPkcs7Guid))
  {
    return EFI_SECURITY_VIOLATION;
  }

  Status = CorebootCapsuleGeometry (&FlashSize, &BlockSize);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  PayloadOffset = sizeof (UINT64) + Authentication.AuthInfo.Hdr.dwLength;
  PayloadSize   = Size - PayloadOffset;
  if ((PayloadSize < FlashSize + 16) || (PayloadSize - FlashSize > 65536 - sizeof (UINT64))) {
    return EFI_BAD_BUFFER_SIZE;
  }

  SignedSize = PayloadSize + sizeof (UINT64);
  Address    = MAX_UINT32;
  Status     = gBS->AllocatePages (
                      AllocateMaxAddress,
                      EfiBootServicesData,
                      EFI_SIZE_TO_PAGES (SignedSize),
                      &Address
                      );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  mSource      = Address;
  mSourcePages = EFI_SIZE_TO_PAGES (SignedSize);
  CopyMem ((VOID *)(UINTN)mSource, (UINT8 *)Image + PayloadOffset, PayloadSize);
  CopyMem ((UINT8 *)(UINTN)mSource + PayloadSize, &Authentication.MonotonicCount, sizeof (UINT64));
  Request.Address     = mSource;
  Request.Size        = (UINT32)SignedSize;
  Request.HeaderSize  = ReadUnaligned32 ((CONST UINT32 *)((CONST UINT8 *)(UINTN)mSource + 4));
  Request.Transaction = 0;
  Status              = Send (COREBOOT_ASS_CAPSULE_BEGIN, &Request, sizeof (Request));
  if (!EFI_ERROR (Status) && (Request.Transaction == 0)) {
    Status = EFI_DEVICE_ERROR;
  }

  if (EFI_ERROR (Status)) {
    CorebootCapsuleClose ();
    return Status;
  }

  mTransaction = Request.Transaction;
  return EFI_SUCCESS;
}

/**
  Have ASS program one block of the accepted image.

  @param[in] Block  The number of the block.

  @retval EFI_SUCCESS        The block was programmed.
  @retval EFI_ACCESS_DENIED  No image is accepted, or Block is out of range.
  @retval Others             ASS failed to program the block.
**/
STATIC
EFI_STATUS
ProgramBlock (
  IN EFI_LBA  Block
  )
{
  COREBOOT_ASS_CAPSULE_BLOCK  Request;

  if ((mTransaction == 0) || (mBlockSize == 0) || (Block >= mFlashSize / mBlockSize)) {
    return EFI_ACCESS_DENIED;
  }

  Request.Transaction = mTransaction;
  Request.Block       = (UINT32)Block;
  return Send (COREBOOT_ASS_CAPSULE_PROGRAM, &Request, sizeof (Request));
}

/**
  Program every block of the image that ASS accepted, then end the transaction.

  @param[in] Progress  Optional function that reports the progress.

  @retval EFI_SUCCESS        The update is complete.
  @retval EFI_ACCESS_DENIED  No image has been accepted.
  @retval EFI_UNSUPPORTED    ASS does not program the flash in this build.
  @retval Others             ASS failed to program a block.
**/
EFI_STATUS
EFIAPI
CorebootCapsuleApply (
  IN EFI_FIRMWARE_MANAGEMENT_UPDATE_IMAGE_PROGRESS  Progress OPTIONAL
  )
{
  UINT32      Flash, BlockSize;
  UINTN       Block;
  EFI_STATUS  Status;

  if (mTransaction == 0) {
    return EFI_ACCESS_DENIED;
  }

  Status = CorebootCapsuleGeometry (&Flash, &BlockSize);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  for (Block = 0; Block < Flash / BlockSize; Block++) {
    Status = ProgramBlock (Block);
    if (EFI_ERROR (Status)) {
      goto Done;
    }

    if (Progress != NULL) {
      Status = Progress ((Block + 1) * 100 / (Flash / BlockSize));
      if (EFI_ERROR (Status)) {
        // A failed display callback must not interrupt a firmware update.
        Progress = NULL;
      }
    }
  }

  Status = EFI_SUCCESS;
Done:
  CorebootCapsuleClose ();
  return Status;
}

/**
  Tell whether ASS programs the flash.

  @retval TRUE   Updates go through CorebootCapsuleApply().
  @retval FALSE  Updates use the FMP driver's own flash path.
**/
BOOLEAN
EFIAPI
CorebootCapsuleIsProtected (
  VOID
  )
{
  return TRUE;
}
