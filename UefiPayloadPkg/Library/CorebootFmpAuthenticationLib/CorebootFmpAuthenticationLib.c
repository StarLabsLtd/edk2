/** @file
  Verify the FMP signature, then hand the capsule to the protected owner.
  Copyright (c) 2026, Star Labs Systems. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include <Uefi.h>
#include <Guid/WinCertificate.h>
#include <Library/BaseCryptLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/CorebootCapsuleLib.h>
#include <Library/FmpAuthenticationLib.h>
#include <Library/MemoryAllocationLib.h>
RETURN_STATUS
EFIAPI
AuthenticateFmpImage(EFI_FIRMWARE_IMAGE_AUTHENTICATION *Image, UINTN ImageSize,
                      CONST UINT8 *PublicKeyData, UINTN PublicKeyDataLength)
{
  UINTN CertSize, SignedSize, Pages;
  UINT8 *Signed;
  BOOLEAN Valid;

  /* A refused image must not leave an earlier transaction open. */
  CorebootCapsuleClose();
  if (!Image || ImageSize < sizeof(*Image)) {
    return RETURN_INVALID_PARAMETER;
  }
  CertSize = Image->AuthInfo.Hdr.dwLength;
  /* Pkcs7Verify() reads the first 17 bytes of the signature unchecked. */
  if (CertSize < OFFSET_OF(WIN_CERTIFICATE_UEFI_GUID, CertData) + 17 ||
      CertSize >= ImageSize - sizeof(UINT64) ||
      Image->AuthInfo.Hdr.wRevision != 0x0200 ||
      Image->AuthInfo.Hdr.wCertificateType != WIN_CERT_TYPE_EFI_GUID) {
    return RETURN_INVALID_PARAMETER;
  }
  if (!CompareGuid(&Image->AuthInfo.CertType, &gEfiCertPkcs7Guid)) {
    return RETURN_UNSUPPORTED;
  }

  /* The signature covers the payload followed by the monotonic count. */
  SignedSize = ImageSize - CertSize;
  Pages = EFI_SIZE_TO_PAGES(SignedSize);
  Signed = AllocatePages(Pages);
  if (!Signed) {
    return RETURN_OUT_OF_RESOURCES;
  }
  CopyMem(Signed, (UINT8 *)Image + sizeof(UINT64) + CertSize, SignedSize - sizeof(UINT64));
  CopyMem(Signed + SignedSize - sizeof(UINT64), &Image->MonotonicCount, sizeof(UINT64));
  Valid = Pkcs7Verify(Image->AuthInfo.CertData,
                      CertSize - OFFSET_OF(WIN_CERTIFICATE_UEFI_GUID, CertData),
                      PublicKeyData, PublicKeyDataLength, Signed, SignedSize);
  FreePages(Signed, Pages);
  if (!Valid) {
    return RETURN_SECURITY_VIOLATION;
  }
  return CorebootCapsuleAuthenticate(Image, ImageSize);
}
