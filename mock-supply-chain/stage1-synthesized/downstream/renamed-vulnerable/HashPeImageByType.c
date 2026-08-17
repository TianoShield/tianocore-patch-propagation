/* Minimal SPIDER-friendly shim for HashPeImageByType.
   Extracted from EDK2 SecurityPkg/Library/DxeImageVerificationLib/DxeImageVerificationLib.c
   This is NOT meant to compile/link into a real binary -- it is a self-contained C file
   suitable for static analysis of the function's pre- vs post-patch behavior. */

typedef unsigned char       UINT8;
typedef unsigned short      UINT16;
typedef unsigned int        UINT32;
typedef unsigned long long  UINT64;
typedef UINT64              UINTN;
typedef UINT8               BOOLEAN;
typedef void                VOID;
typedef UINTN               EFI_STATUS;
typedef UINT8 *             EFI_HASH;

#define TRUE                ((BOOLEAN)1)
#define FALSE               ((BOOLEAN)0)
#define EFI_SUCCESS           (0)
#define EFI_UNSUPPORTED       (3)
#define EFI_OUT_OF_RESOURCES  (9)

#define TWO_BYTE_ENCODE  0x82

typedef struct {
  UINT8   *OidValue;
  UINTN    OidLength;
} HASH_TABLE_ENTRY;

extern HASH_TABLE_ENTRY mHash[];
extern UINT32           HASH_ALG_SHA256;
extern UINTN            HASHALG_MAX;

VOID   *AllocatePool (UINTN);
VOID    FreePool     (VOID *);
INTN    CompareMem   (VOID *, VOID *, UINTN);
BOOLEAN HashUpdate   (VOID *, VOID *, UINTN);
BOOLEAN HashFinal    (VOID *, UINT8 *);
typedef BOOLEAN (*HASH_INIT_FN)(VOID *);
typedef BOOLEAN (*HASH_INIT_NEW_FN)(VOID **);
extern HASH_INIT_FN HashInit;
extern HASH_INIT_NEW_FN HashInitNew;
UINTN GetHashSizeFromAlgo (UINT32);

/**
  Recognize the Hash algorithm in PE/COFF Authenticode and calculate hash of
  Pe/Coff image based on the authenticode image hashing in PE/COFF Specification
  8.0 Appendix A

  Caution: This function may receive untrusted input.
  PE/COFF image is external input, so this function will validate its data structure
  within this image buffer before use.

  @param[in]  AuthData            Pointer to the Authenticode Signature retrieved from signed image.
  @param[in]  AuthDataSize        Size of the Authenticode Signature in bytes.

  @retval EFI_UNSUPPORTED             Hash algorithm is not supported.
  @retval EFI_SUCCESS                 Hash successfully.

**/
EFI_STATUS
HashPeImageByType (
  IN UINT8  *AuthBlob,
  IN UINTN  AuthBlobLen
  )
{
  UINT8  CipherIdx;

  for (CipherIdx = 0; CipherIdx < HASHALG_MAX; CipherIdx++) {
    //
    // Check the Hash algorithm in PE/COFF Authenticode.
    //    According to PKCS#7 Definition:
    //        SignedData ::= SEQUENCE {
    //            version Version,
    //            digestAlgorithms DigestAlgorithmIdentifiers,
    //            contentInfo ContentInfo,
    //            .... }
    //    The DigestAlgorithmIdentifiers can be used to determine the hash algorithm in PE/COFF hashing
    //    This field has the fixed offset (+32) in final Authenticode ASN.1 data.
    //    Fixed offset (+32) is calculated based on two bytes of length encoding.
    //
    if ((*(AuthBlob + 1) & TWO_BYTE_ENCODE) != TWO_BYTE_ENCODE) {
      //
      // Only support two bytes of Long Form of Length Encoding.
      //
      continue;
    }

    if (AuthBlobLen < 32 + mHash[CipherIdx].OidLength) {
      return EFI_UNSUPPORTED;
    }

    if (CompareMem (AuthBlob + 32, mHash[CipherIdx].OidValue, mHash[CipherIdx].OidLength) == 0) {
      break;
    }
  }

  if (CipherIdx == HASHALG_MAX) {
    return EFI_UNSUPPORTED;
  }

  //
  // HASH PE Image based on Hash algorithm in PE/COFF Authenticode.
  //
  if (!HashPeImage (CipherIdx)) {
    return EFI_UNSUPPORTED;
  }

  return EFI_SUCCESS;
}
