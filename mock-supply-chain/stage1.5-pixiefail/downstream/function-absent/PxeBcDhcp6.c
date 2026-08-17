/* Minimal SPIDER-friendly shim for PxeBcHandleDhcp6Offer (CVE-2023-45234).
   Extracted from EDK2 NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c.
   This is NOT meant to compile/link into a real binary -- it is a self-contained
   C file suitable for static analysis of the function's pre- vs post-patch behavior. */

typedef unsigned char       UINT8;
typedef unsigned short      UINT16;
typedef unsigned int        UINT32;
typedef unsigned long long  UINT64;
typedef UINT64              UINTN;
typedef UINT8               BOOLEAN;
typedef void                VOID;
typedef UINTN               EFI_STATUS;

#define TRUE  ((BOOLEAN)1)
#define FALSE ((BOOLEAN)0)
#define EFI_SUCCESS         (0)
#define EFI_OUT_OF_RESOURCES (9)
#define EFI_INVALID_PARAMETER (2)
#define EFI_DEVICE_ERROR     (7)
#define EFI_NOT_FOUND        (14)
#define EFI_BUFFER_TOO_SMALL (5)
#define EFI_ALREADY_STARTED  (20)

#define DHCP6_OPT_DNS_SERVERS   23
#define PXEBC_DHCP6_BOOT_FILE_URL_OPTION 59

#define ASSERT(x)
#define HTONS(x) (x)
#define NTOHS(x) (x)

typedef struct EFI_DHCP6_PACKET_OPTION { UINT16 OpCode; UINT16 OpLen; UINT8 Data[1]; } EFI_DHCP6_PACKET_OPTION;
typedef struct EFI_DHCP6_PACKET        { UINT32 Size; UINT32 Length; UINT8 Dhcp6[1]; } EFI_DHCP6_PACKET;
typedef struct PXEBC_DHCP6_PACKET_CACHE {
  EFI_DHCP6_PACKET         Packet;
  EFI_DHCP6_PACKET_OPTION  *OptList[20];
} PXEBC_DHCP6_PACKET_CACHE;
typedef struct PXEBC_PRIVATE_DATA {
  UINT32                   SelectIndex;
  UINT32                   OfferNum;
  UINT8                    OfferBuffer[16];
  PXEBC_DHCP6_PACKET_CACHE Mode;
  UINT8                    *DnsServer;
  UINTN                    DnsServerLen;
} PXEBC_PRIVATE_DATA;

EFI_STATUS PxeBcExtractBootFileUrl (PXEBC_PRIVATE_DATA *, UINT8 **, UINT16 *, UINT8 *, UINT16);
EFI_STATUS PxeBcExtractBootFileParam (UINT8 *, UINT16 *);
EFI_STATUS PxeBcCopyDhcp6Proxy (PXEBC_PRIVATE_DATA *, UINT32);
EFI_STATUS PxeBcCopyDhcp6Ack (PXEBC_PRIVATE_DATA *, EFI_DHCP6_PACKET *, BOOLEAN);
EFI_STATUS PxeBcDhcp6Discover (PXEBC_PRIVATE_DATA *, UINT16, UINT16 *, BOOLEAN, UINT8 *);
VOID       CopyMem (VOID *, VOID *, UINTN);
VOID      *AllocateZeroPool (UINTN);
VOID       FreePool (VOID *);
BOOLEAN    IsDhcp6Started;


/* This vendor's PXE driver does not include PxeBcHandleDhcp6Offer. */
EFI_STATUS
UnrelatedHelper (PXEBC_PRIVATE_DATA *Private)
{
  if (Private == 0) return EFI_INVALID_PARAMETER;
  return EFI_SUCCESS;
}
