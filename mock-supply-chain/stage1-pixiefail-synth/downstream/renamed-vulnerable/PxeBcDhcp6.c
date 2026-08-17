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

/**
  Handle the DHCPv6 offer packet.

  @param[in]  DriverState             The pointer to PXEBC_PRIVATE_DATA.

  @retval     EFI_SUCCESS           Handled the DHCPv6 offer packet successfully.
  @retval     EFI_NO_RESPONSE       No response to the following request packet.
  @retval     EFI_OUT_OF_RESOURCES  Failed to allocate resources.
  @retval     EFI_BUFFER_TOO_SMALL  Can't cache the offer pacet.

**/
EFI_STATUS
PxeBcHandleDhcp6Offer (
  IN PXEBC_PRIVATE_DATA  *DriverState
  )
{
  PXEBC_DHCP6_PACKET_CACHE  *DhcpCachePtr;
  EFI_STATUS                Rc;
  PXEBC_OFFER_TYPE          OfferType;
  UINT32                    ProxyIndex;
  UINT32                    SelectIndex;
  UINT32                    Idx;

  ASSERT (DriverState->SelectIndex > 0);
  SelectIndex = (UINT32)(DriverState->SelectIndex - 1);
  ASSERT (SelectIndex < PXEBC_OFFER_MAX_NUM);
  DhcpCachePtr = &DriverState->OfferBuffer[SelectIndex].Dhcp6;
  Rc = EFI_SUCCESS;

  //
  // First try to cache DNS server address if DHCP6 offer provides.
  //
  if (DhcpCachePtr->OptList[PXEBC_DHCP6_IDX_DNS_SERVER] != NULL) {
    DriverState->DnsServer = AllocateZeroPool (NTOHS (DhcpCachePtr->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->OpLen));
    if (DriverState->DnsServer == NULL) {
      return EFI_OUT_OF_RESOURCES;
    }

    CopyMem (DriverState->DnsServer, DhcpCachePtr->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->Data, sizeof (EFI_IPv6_ADDRESS));
  }

  if (DhcpCachePtr->OfferType == PxeOfferTypeDhcpBinl) {
    //
    // DhcpBinl offer is selected, so need try to request bootfilename by this offer.
    //
    if (EFI_ERROR (PxeBcRetryDhcp6Binl (DriverState, SelectIndex))) {
      Rc = EFI_NO_RESPONSE;
    }
  } else if (DhcpCachePtr->OfferType == PxeOfferTypeDhcpOnly) {
    if (DriverState->IsProxyRecved) {
      //
      // DhcpOnly offer is selected, so need try to request bootfilename.
      //
      ProxyIndex = 0;
      if (DriverState->IsOfferSorted) {
        //
        // The proxy offer should be determined if select by default policy.
        // IsOfferSorted means all offers are labeled by OfferIndex.
        //
        ASSERT (DriverState->OfferCount[DriverState->SelectProxyType] > 0);

        if (DriverState->SelectProxyType == PxeOfferTypeProxyBinl) {
          //
          // Try all the cached ProxyBinl offer one by one to request bootfilename.
          //
          for (Idx = 0; Idx < DriverState->OfferCount[DriverState->SelectProxyType]; Idx++) {
            ProxyIndex = DriverState->OfferIndex[DriverState->SelectProxyType][Idx];
            if (!EFI_ERROR (PxeBcRetryDhcp6Binl (DriverState, ProxyIndex))) {
              break;
            }
          }

          if (Idx == DriverState->OfferCount[DriverState->SelectProxyType]) {
            Rc = EFI_NO_RESPONSE;
          }
        } else {
          //
          // For other proxy offers (pxe10 or wfm11a), only one is buffered.
          //
          ProxyIndex = DriverState->OfferIndex[DriverState->SelectProxyType][0];
        }
      } else {
        //
        // The proxy offer should not be determined if select by received order.
        //
        Rc = EFI_NO_RESPONSE;

        for (Idx = 0; Idx < DriverState->OfferNum; Idx++) {
          OfferType = DriverState->OfferBuffer[Idx].Dhcp6.OfferType;

          if (!IS_PROXY_OFFER (OfferType)) {
            //
            // Skip non proxy dhcp offers.
            //
            continue;
          }

          if (OfferType == PxeOfferTypeProxyBinl) {
            //
            // Try all the cached ProxyBinl offer one by one to request bootfilename.
            //
            if (EFI_ERROR (PxeBcRetryDhcp6Binl (DriverState, Idx))) {
              continue;
            }
          }

          DriverState->SelectProxyType = OfferType;
          ProxyIndex               = Idx;
          Rc                   = EFI_SUCCESS;
          break;
        }
      }

      if (!EFI_ERROR (Rc) && (DriverState->SelectProxyType != PxeOfferTypeProxyBinl)) {
        //
        // Success to try to request by a ProxyPxe10 or ProxyWfm11a offer, copy and parse it.
        //
        Rc = PxeBcCopyDhcp6Proxy (DriverState, ProxyIndex);
      }
    } else {
      //
      //  Otherwise, the bootfilename must be included in DhcpOnly offer.
      //
      ASSERT (DhcpCachePtr->OptList[PXEBC_DHCP6_IDX_BOOT_FILE_URL] != NULL);
    }
  }

  if (!EFI_ERROR (Rc)) {
    //
    // All PXE boot information is ready by now.
    //
    Rc                                 = PxeBcCopyDhcp6Ack (DriverState, &DriverState->DhcpAck.Dhcp6.Packet.Ack, TRUE);
    DriverState->PxeBc.Mode->DhcpDiscoverValid = TRUE;
  }

  return Rc;
}
