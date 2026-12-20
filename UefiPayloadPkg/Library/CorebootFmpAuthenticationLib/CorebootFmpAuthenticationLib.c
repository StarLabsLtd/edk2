/** @file
  Verify the PKCS#7 signature of an FMP image, then hand it to ASS.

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

/**
  Verify the PKCS#7 signature of an image, then have ASS check its flash layout
  and prepare the update.

  @param[in] Image                The image, starting with its authentication header.
  @param[in] ImageSize            The size of the image in bytes.
  @param[in] PublicKeyData        The certificate to verify the signature with.
  @param[in] PublicKeyDataLength  The size of PublicKeyData in bytes.

  @retval RETURN_SUCCESS             Both checks passed.
  @retval RETURN_INVALID_PARAMETER   The authentication header is not valid.
  @retval RETURN_UNSUPPORTED         The signature is not PKCS#7.
  @retval RETURN_OUT_OF_RESOURCES    There is no memory for the signed data.
  @retval RETURN_SECURITY_VIOLATION  The signature does not match.
  @retval Others                     ASS refused the image.
**/
RETURN_STATUS
EFIAPI
AuthenticateFmpImage (
  IN EFI_FIRMWARE_IMAGE_AUTHENTICATION  *Image,
  IN UINTN                              ImageSize,
  IN CONST UINT8                        *PublicKeyData,
  IN UINTN                              PublicKeyDataLength
  )
{
  UINTN    CertSize, SignedSize, Pages;
  UINT8    *Signed;
  BOOLEAN  Valid;

  /* A refused image must not leave an earlier transaction open. */
  CorebootCapsuleClose ();
  if ((Image == NULL) || (ImageSize < sizeof (*Image))) {
    return RETURN_INVALID_PARAMETER;
  }

  CertSize = Image->AuthInfo.Hdr.dwLength;
  /* Pkcs7Verify() reads the first 17 bytes of the signature unchecked. */
  if ((CertSize < OFFSET_OF (WIN_CERTIFICATE_UEFI_GUID, CertData) + 17) ||
      (CertSize >= ImageSize - sizeof (UINT64)) ||
      (Image->AuthInfo.Hdr.wRevision != 0x0200) ||
      (Image->AuthInfo.Hdr.wCertificateType != WIN_CERT_TYPE_EFI_GUID))
  {
    return RETURN_INVALID_PARAMETER;
  }

  if (!CompareGuid (&Image->AuthInfo.CertType, &gEfiCertPkcs7Guid)) {
    return RETURN_UNSUPPORTED;
  }

  /* The signature covers the payload followed by the monotonic count. */
  SignedSize = ImageSize - CertSize;
  Pages      = EFI_SIZE_TO_PAGES (SignedSize);
  Signed     = AllocatePages (Pages);
  if (Signed == NULL) {
    return RETURN_OUT_OF_RESOURCES;
  }

  CopyMem (Signed, (UINT8 *)Image + sizeof (UINT64) + CertSize, SignedSize - sizeof (UINT64));
  CopyMem (Signed + SignedSize - sizeof (UINT64), &Image->MonotonicCount, sizeof (UINT64));
  Valid = Pkcs7Verify (
            Image->AuthInfo.CertData,
            CertSize - OFFSET_OF (WIN_CERTIFICATE_UEFI_GUID, CertData),
            PublicKeyData,
            PublicKeyDataLength,
            Signed,
            SignedSize
            );
  FreePages (Signed, Pages);
  if (!Valid) {
    return RETURN_SECURITY_VIOLATION;
  }

  return CorebootCapsuleAuthenticate (Image, ImageSize);
}
