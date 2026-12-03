/** @file
  Verify capsule data without allocating an image-sized buffer.
  Copyright (c) 2026, Star Labs Systems. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include <Library/CapsuleVerifyLib.h>
#include <Library/BaseMemoryLib.h>
#include <limits.h>
#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

STATIC
int
ReadSignedBytes (BIO *Bio, char *Output, int Capacity)
{
  CAPSULE_VERIFIER *State;
  UINTN Size;
  UINTN Start;
  UINTN End;
  UINTN Take;
  UINTN MetadataStart;
  UINTN ImageEnd;
  unsigned int DigestSize;

  State = BIO_get_data (Bio);
  if ((State == NULL) || (Output == NULL) || (Capacity <= 0) || State->Failed) {
    return -1;
  }

  Size = State->SignedSize - State->Position;
  if (Size > (UINTN)Capacity) {
    Size = (UINTN)Capacity;
  }
  if (Size > sizeof (State->Buffer)) {
    Size = sizeof (State->Buffer);
  }
  if (Size == 0) {
    return 0;
  }

  if (!State->Read (State->Context, State->Position, State->Buffer, Size)) {
    State->Failed = TRUE;
    return -1;
  }

  /* Keep policy metadata from the very same snapshots being authenticated.
     The owner must not reread a mutable header or manifest after verification. */
  ImageEnd = State->ImageOffset + State->ImageSize;
  if (State->Position < State->ImageOffset) {
    Take = State->ImageOffset - State->Position;
    if (Take > Size) {
      Take = Size;
    }
    CopyMem (State->Metadata + State->Position, State->Buffer, Take);
  }
  MetadataStart = State->Position > ImageEnd ? State->Position : ImageEnd;
  if (MetadataStart < State->Position + Size) {
    CopyMem (State->Metadata + State->ImageOffset + MetadataStart - ImageEnd,
              State->Buffer + MetadataStart - State->Position,
              State->Position + Size - MetadataStart);
  }

  /* Hash the same protected snapshot supplied to signature verification. */
  Start = State->Position;
  End = Start + Size;
  if (Start < State->ImageOffset) {
    Start = State->ImageOffset;
  }
  if (End > State->ImageOffset + State->ImageSize) {
    End = State->ImageOffset + State->ImageSize;
  }
  while (Start < End) {
    Take = CAPSULE_BLOCK_SIZE - State->BlockUsed;
    if (Take > End - Start) {
      Take = End - Start;
    }
    if (!EVP_DigestUpdate (State->BlockDigest,
                           State->Buffer + Start - State->Position, Take)) {
      State->Failed = TRUE;
      return -1;
    }
    State->BlockUsed += Take;
    Start += Take;
    if (State->BlockUsed == CAPSULE_BLOCK_SIZE) {
      if ((State->BlockCount >= CAPSULE_MAX_BLOCKS) ||
          !EVP_DigestFinal_ex (State->BlockDigest, State->Hashes[State->BlockCount], &DigestSize) ||
          (DigestSize != CAPSULE_SHA256_SIZE) ||
          !EVP_DigestInit_ex (State->BlockDigest, EVP_sha256 (), NULL))
      {
        State->Failed = TRUE;
        return -1;
      }
      State->BlockCount++;
      State->BlockUsed = 0;
    }
  }

  CopyMem (Output, State->Buffer, Size);
  State->Position += Size;
  return (int)Size;
}

STATIC
long
StreamControl (BIO *Bio, int Command, long Number, VOID *Pointer)
{
  CAPSULE_VERIFIER *State;

  (void)Number;
  (void)Pointer;
  State = BIO_get_data (Bio);
  if (Command == BIO_CTRL_FLUSH) {
    return 1;
  }
  if (Command == BIO_CTRL_EOF) {
    return (State != NULL) && (State->Position == State->SignedSize);
  }
  return 0;
}

BOOLEAN
CapsuleTrustValid (CONST UINT8 *Root, UINTN RootSize)
{
  CONST unsigned char *Cursor;
  X509 *Certificate;
  BOOLEAN Valid;

  if ((Root == NULL) || (RootSize == 0) || (RootSize > INT_MAX)) {
    return FALSE;
  }
  Cursor = Root;
  Certificate = d2i_X509 (NULL, &Cursor, (long)RootSize);
  Valid = (Certificate != NULL) && (Cursor == Root + RootSize) &&
          (X509_get0_pubkey (Certificate) != NULL);
  X509_free (Certificate);
  return Valid;
}

STATIC
CONST UINT8 *
ReadDerObject (CONST UINT8 **Cursor, CONST UINT8 *Limit, int Type, int Class)
{
  long Length;
  int Tag;
  int TagClass;
  int Flags = ASN1_get_object (Cursor, &Length, &Tag, &TagClass, (long)(Limit - *Cursor));

  if ((Flags & 0x81) || (Tag != Type) || (TagClass != Class) ||
      (Length < 0) || (Length > Limit - *Cursor)) {
    return NULL;
  }
  return *Cursor + Length;
}

STATIC
BOOLEAN
HasSingleSha512Digest (CONST UINT8 *Signature, UINTN Size)
{
  /* DER AlgorithmIdentifier for SHA-512 with absent parameters. */
  STATIC CONST UINT8 Sha512[] = {
    0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03
  };
  CONST UINT8 *Cursor = Signature;
  CONST UINT8 *Limit = Signature + Size;
  CONST UINT8 *End;

  /* ContentInfo SEQUENCE, contentType OID, explicit content, SignedData SEQUENCE. */
  if (ReadDerObject (&Cursor, Limit, V_ASN1_SEQUENCE, V_ASN1_UNIVERSAL) != Limit) {
    return FALSE;
  }
  Cursor = ReadDerObject (&Cursor, Limit, V_ASN1_OBJECT, V_ASN1_UNIVERSAL);
  if (Cursor == NULL) {
    return FALSE;
  }
  End = ReadDerObject (&Cursor, Limit, 0, V_ASN1_CONTEXT_SPECIFIC);
  if ((End != Limit) ||
      (ReadDerObject (&Cursor, End, V_ASN1_SEQUENCE, V_ASN1_UNIVERSAL) != End)) {
    return FALSE;
  }

  /* SignedData version and digestAlgorithms SET. Skip the remaining fields. */
  Cursor = ReadDerObject (&Cursor, End, V_ASN1_INTEGER, V_ASN1_UNIVERSAL);
  if (Cursor == NULL) {
    return FALSE;
  }
  End = ReadDerObject (&Cursor, End, V_ASN1_SET, V_ASN1_UNIVERSAL);
  return (End != NULL) && ((UINTN)(End - Cursor) == sizeof (Sha512)) &&
         CompareMem (Cursor, Sha512, sizeof (Sha512)) == 0;
}

STATIC
BOOLEAN
VerifyMlDsa65 (CMS_ContentInfo *Message, X509_STORE *Store, BIO *Stream)
{
  STACK_OF (CMS_SignerInfo) *Signers;
  CMS_SignerInfo *Signer;
  EVP_PKEY *Key;
  X509_ALGOR *Digest;
  X509_ALGOR *SignatureAlgorithm;
  CONST ASN1_OBJECT *Type;
  int Parameters;

  if ((OBJ_obj2nid (CMS_get0_type (Message)) != NID_pkcs7_signed) ||
      (CMS_is_detached (Message) != 1) ||
      (OBJ_obj2nid (CMS_get0_eContentType (Message)) != NID_pkcs7_data)) {
    return FALSE;
  }

  Signers = CMS_get0_SignerInfos (Message);
  if ((sk_CMS_SignerInfo_num (Signers) != 1) ||
      (CMS_set1_signers_certs (Message, NULL, 0) != 1)) {
    return FALSE;
  }
  Signer = sk_CMS_SignerInfo_value (Signers, 0);
  CMS_SignerInfo_get0_algs (Signer, &Key, NULL, &Digest, &SignatureAlgorithm);
  X509_ALGOR_get0 (&Type, &Parameters, NULL, SignatureAlgorithm);
  if ((OBJ_obj2nid (Type) != NID_ML_DSA_65) || (Parameters != V_ASN1_UNDEF) ||
      (Key == NULL) || !EVP_PKEY_is_a (Key, "ML-DSA-65")) {
    return FALSE;
  }

  X509_ALGOR_get0 (&Type, &Parameters, NULL, Digest);
  if ((OBJ_obj2nid (Type) != NID_sha512) || (Parameters != V_ASN1_UNDEF)) {
    return FALSE;
  }

  /* Signed attributes and a single content digest keep verification bounded. */
  Type = CMS_signed_get0_data_by_OBJ (Signer, OBJ_nid2obj (NID_pkcs9_contentType),
                                    -3, V_ASN1_OBJECT);
  return OBJ_obj2nid (Type) == NID_pkcs7_data &&
         CMS_verify (Message, NULL, Store, Stream, NULL, CMS_BINARY) == 1;
}

STATIC
BOOLEAN
VerifySignature (CONST UINT8 *Signature, UINTN Size, X509_STORE *Store, BIO *Stream)
{
  CONST unsigned char *Cursor = Signature;
  CMS_ContentInfo *Message;
  BOOLEAN Verified;

  if (!HasSingleSha512Digest (Signature, Size)) {
    return FALSE;
  }
  Message = d2i_CMS_ContentInfo (NULL, &Cursor, (long)Size);
  Verified = (Message != NULL) && (Cursor == Signature + Size) &&
             VerifyMlDsa65 (Message, Store, Stream);
  CMS_ContentInfo_free (Message);
  return Verified;
}

BOOLEAN
CapsuleVerify (CAPSULE_VERIFIER *State, CONST UINT8 *Signature,
               UINTN SignatureSize, CONST UINT8 *Root, UINTN RootSize)
{
  BIO_METHOD *Method = NULL;
  BIO *Stream = NULL;
  X509 *Certificate = NULL;
  X509_STORE *Store = NULL;
  CONST unsigned char *Cursor;

  if (State == NULL) {
    return FALSE;
  }
  State->Verified = FALSE;
  State->Position = 0;
  State->BlockUsed = 0;
  State->BlockCount = 0;
  State->Failed = FALSE;
  State->BlockDigest = NULL;
  State->MetadataSize = 0;
  if ((State->Read == NULL) || (Signature == NULL) || (SignatureSize == 0) ||
      (SignatureSize > INT_MAX) || (Root == NULL) || (RootSize == 0) ||
      (RootSize > INT_MAX) || (State->SignedSize > INT_MAX) ||
      (State->ImageOffset > State->SignedSize) ||
      (State->ImageSize > State->SignedSize - State->ImageOffset) ||
      (State->ImageSize == 0) || (State->ImageSize % CAPSULE_BLOCK_SIZE != 0) ||
      (State->ImageSize / CAPSULE_BLOCK_SIZE > CAPSULE_MAX_BLOCKS))
  {
    return FALSE;
  }
  State->MetadataSize = State->SignedSize - State->ImageSize;
  if (State->MetadataSize > sizeof (State->Metadata)) {
    return FALSE;
  }

  Cursor = Root;
  Certificate = d2i_X509 (NULL, &Cursor, (long)RootSize);
  Store = X509_STORE_new ();
  State->BlockDigest = EVP_MD_CTX_new ();
  Method = BIO_meth_new (BIO_TYPE_SOURCE_SINK, "protected capsule stream");
  if ((Certificate == NULL) || (Cursor != Root + RootSize) ||
      (Store == NULL) || (State->BlockDigest == NULL) || (Method == NULL) ||
      !X509_STORE_add_cert (Store, Certificate) ||
      !X509_STORE_set_flags (Store, X509_V_FLAG_PARTIAL_CHAIN | X509_V_FLAG_NO_CHECK_TIME) ||
      !X509_STORE_set_purpose (Store, X509_PURPOSE_ANY) ||
      !EVP_DigestInit_ex (State->BlockDigest, EVP_sha256 (), NULL) ||
      !BIO_meth_set_read (Method, ReadSignedBytes) ||
      !BIO_meth_set_ctrl (Method, StreamControl))
  {
    goto Done;
  }
  Stream = BIO_new (Method);
  if (Stream == NULL) {
    goto Done;
  }
  BIO_set_init (Stream, 1);
  BIO_set_data (Stream, State);
  State->Verified = VerifySignature (Signature, SignatureSize, Store, Stream) &&
                    !State->Failed && (State->Position == State->SignedSize) &&
                    (State->BlockUsed == 0) &&
                    (State->BlockCount == State->ImageSize / CAPSULE_BLOCK_SIZE);
Done:
  BIO_free (Stream);
  BIO_meth_free (Method);
  EVP_MD_CTX_free (State->BlockDigest);
  State->BlockDigest = NULL;
  X509_STORE_free (Store);
  X509_free (Certificate);
  return State->Verified;
}

BOOLEAN
CapsuleReadVerifiedBlock (CAPSULE_VERIFIER *State, UINTN Block)
{
  UINT8 Digest[CAPSULE_SHA256_SIZE];
  unsigned int Size;

  if ((State == NULL) || !State->Verified || (Block >= State->BlockCount)) {
    return FALSE;
  }
  if (!State->Read (State->Context, State->ImageOffset + Block * CAPSULE_BLOCK_SIZE,
                    State->Buffer, sizeof (State->Buffer)) ||
      !EVP_Digest (State->Buffer, sizeof (State->Buffer), Digest, &Size, EVP_sha256 (), NULL) ||
      (Size != sizeof (Digest)) ||
      (CompareMem (Digest, State->Hashes[Block], sizeof (Digest)) != 0))
  {
    State->Verified = FALSE;
    return FALSE;
  }
  return TRUE;
}
