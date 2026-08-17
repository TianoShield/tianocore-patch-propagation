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
  Cache the DHCPv6 DNS Server addresses

  @param[in] Private               The pointer to PXEBC_PRIVATE_DATA.
  @param[in] Cache6                The pointer to PXEBC_DHCP6_PACKET_CACHE.

  @retval    EFI_SUCCESS           Cache the DHCPv6 DNS Server address successfully.
  @retval    EFI_OUT_OF_RESOURCES  Failed to allocate resources.
  @retval    EFI_DEVICE_ERROR      The DNS Server Address Length provided by a untrusted
                                   option is not a multiple of 16 bytes (sizeof (EFI_IPv6_ADDRESS)).
**/
EFI_STATUS
PxeBcCacheDnsServerAddresses (
  IN PXEBC_PRIVATE_DATA        *Private,
  IN PXEBC_DHCP6_PACKET_CACHE  *Cache6
  )
{
  UINT16  DnsServerLen;

  DnsServerLen = NTOHS (Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->OpLen);
  //
  // Make sure that the number is nonzero
  //
  if (DnsServerLen == 0) {
    return EFI_DEVICE_ERROR;
  }

  //
  // Make sure the DnsServerlen is a multiple of EFI_IPv6_ADDRESS (16)
  //
  if (DnsServerLen % sizeof (EFI_IPv6_ADDRESS) != 0) {
    return EFI_DEVICE_ERROR;
  }

  //
  // This code is currently written to only support a single DNS Server instead
  // of multiple such as is spec defined (RFC3646, Section 3). The proper behavior
  // would be to allocate the full space requested, CopyMem all of the data,
  // and then add a DnsServerCount field to Private and update additional code
  // that depends on this.
  //
  // To support multiple DNS servers the `AllocationSize` would need to be changed to DnsServerLen
  //
  // This is tracked in https://bugzilla.tianocore.org/show_bug.cgi?id=1886
  //
  Private->DnsServer = AllocateZeroPool (sizeof (EFI_IPv6_ADDRESS));
  if (Private->DnsServer == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  //
  // Intentionally only copy over the first server address.
  // To support multiple DNS servers, the `Length` would need to be changed to DnsServerLen
  //
  CopyMem (Private->DnsServer, Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->Data, sizeof (EFI_IPv6_ADDRESS));

  return EFI_SUCCESS;
}

/**
  Handle the DHCPv6 offer packet.

  @param[in]  Private             The pointer to PXEBC_PRIVATE_DATA.

  @retval     EFI_SUCCESS           Handled the DHCPv6 offer packet successfully.
  @retval     EFI_NO_RESPONSE       No response to the following request packet.
  @retval     EFI_OUT_OF_RESOURCES  Failed to allocate resources.
  @retval     EFI_BUFFER_TOO_SMALL  Can't cache the offer pacet.

**/
EFI_STATUS
PxeBcHandleDhcp6Offer (
  IN PXEBC_PRIVATE_DATA  *Private
  )
{
  PXEBC_DHCP6_PACKET_CACHE  *Cache6;
  EFI_STATUS                Status;
  PXEBC_OFFER_TYPE          OfferType;
  UINT32                    ProxyIndex;
  UINT32                    SelectIndex;
  UINT32                    Index;

  ASSERT (Private != NULL);
  ASSERT (Private->SelectIndex > 0);
  SelectIndex = (UINT32)(Private->SelectIndex - 1);
  ASSERT (SelectIndex < PXEBC_OFFER_MAX_NUM);
  Cache6 = &Private->OfferBuffer[SelectIndex].Dhcp6;
  Status = EFI_SUCCESS;

  //
  // First try to cache DNS server addresses if DHCP6 offer provides.
  //
  if (Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER] != NULL) {
    Status = PxeBcCacheDnsServerAddresses (Private, Cache6);
    if (EFI_ERROR (Status)) {
      return Status;
    }
  }

  if (Cache6->OfferType == PxeOfferTypeDhcpBinl) {
    //
    // DhcpBinl offer is selected, so need try to request bootfilename by this offer.
    //
    if (EFI_ERROR (PxeBcRetryDhcp6Binl (Private, SelectIndex))) {
      Status = EFI_NO_RESPONSE;
    }
  } else if (Cache6->OfferType == PxeOfferTypeDhcpOnly) {
    if (Private->IsProxyRecved) {
      //
      // DhcpOnly offer is selected, so need try to request bootfilename.
      //
      ProxyIndex = 0;
      if (Private->IsOfferSorted) {
        //
        // The proxy offer should be determined if select by default policy.
        // IsOfferSorted means all offers are labeled by OfferIndex.
        //
        ASSERT (Private->OfferCount[Private->SelectProxyType] > 0);

        if (Private->SelectProxyType == PxeOfferTypeProxyBinl) {
          //
          // Try all the cached ProxyBinl offer one by one to request bootfilename.
          //
          for (Index = 0; Index < Private->OfferCount[Private->SelectProxyType]; Index++) {
            ProxyIndex = Private->OfferIndex[Private->SelectProxyType][Index];
            if (!EFI_ERROR (PxeBcRetryDhcp6Binl (Private, ProxyIndex))) {
              break;
            }
          }

          if (Index == Private->OfferCount[Private->SelectProxyType]) {
            Status = EFI_NO_RESPONSE;
          }
        } else {
          //
          // For other proxy offers (pxe10 or wfm11a), only one is buffered.
          //
          ProxyIndex = Private->OfferIndex[Private->SelectProxyType][0];
        }
      } else {
        //
        // The proxy offer should not be determined if select by received order.
        //
        Status = EFI_NO_RESPONSE;

        for (Index = 0; Index < Private->OfferNum; Index++) {
          OfferType = Private->OfferBuffer[Index].Dhcp6.OfferType;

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
            if (EFI_ERROR (PxeBcRetryDhcp6Binl (Private, Index))) {
              continue;
            }
          }

          Private->SelectProxyType = OfferType;
          ProxyIndex               = Index;
          Status                   = EFI_SUCCESS;
          break;
        }
      }

      if (!EFI_ERROR (Status) && (Private->SelectProxyType != PxeOfferTypeProxyBinl)) {
        //
        // Success to try to request by a ProxyPxe10 or ProxyWfm11a offer, copy and parse it.
        //
        Status = PxeBcCopyDhcp6Proxy (Private, ProxyIndex);
      }
    } else {
      //
      //  Otherwise, the bootfilename must be included in DhcpOnly offer.
      //
      ASSERT (Cache6->OptList[PXEBC_DHCP6_IDX_BOOT_FILE_URL] != NULL);
    }
  }

  if (!EFI_ERROR (Status)) {
    //
    // All PXE boot information is ready by now.
    //
    Status                                 = PxeBcCopyDhcp6Ack (Private, &Private->DhcpAck.Dhcp6.Packet.Ack, TRUE);
    Private->PxeBc.Mode->DhcpDiscoverValid = TRUE;
  }

  return Status;
}
