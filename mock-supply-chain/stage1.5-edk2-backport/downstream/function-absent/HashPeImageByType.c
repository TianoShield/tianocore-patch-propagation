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


/* This vendor's image-verification library does not include HashPeImageByType.
   The propagation tool should classify this vendor as NOT_APPLICABLE. */

EFI_STATUS
SomeOtherUnrelatedFunction (
  IN UINT8  *Buffer,
  IN UINTN   BufferSize
  )
{
  if (BufferSize == 0) {
    return EFI_UNSUPPORTED;
  }
  return EFI_SUCCESS;
}
