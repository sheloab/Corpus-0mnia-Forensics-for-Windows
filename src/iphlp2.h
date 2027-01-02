/* C0F for Windows - mirrors of the Vista-and-later iphlpapi structures used for IPv6 neighbours and routes.
 * The product is built with WINVER 0x0502 (Windows Server 2003 R2), so netioapi.h is not included; the functions
 * are loaded at run time. tests/layout-check.c compares every size and offset here with the SDK header at build time.
 * SPDX-License-Identifier: MIT OR GPL-2.0-or-later */
#ifndef C0F_IPHLP2_H
#define C0F_IPHLP2_H
#include <windows.h>
#include <stdint.h>

typedef struct { DWORD raw[7]; } iphlp_sockaddr_inet;             /* SOCKADDR_INET (28 bytes, 4-byte aligned): family (USHORT) at 0; IPv6: port 2, address 8, scope 24 */
typedef struct { iphlp_sockaddr_inet Prefix; BYTE PrefixLength; } iphlp_ip_address_prefix;   /* IP_ADDRESS_PREFIX */

typedef struct {                                                   /* MIB_IPNET_ROW2 */
  iphlp_sockaddr_inet Address;
  DWORD InterfaceIndex;
  uint64_t InterfaceLuid;
  BYTE PhysicalAddress[32];
  DWORD PhysicalAddressLength;
  DWORD State;                                                     /* NL_NEIGHBOR_STATE */
  BYTE Flags;
  DWORD ReachabilityTime;
} iphlp_ipnet_row2;

typedef struct { DWORD NumEntries; iphlp_ipnet_row2 Table[1]; } iphlp_ipnet_table2;   /* MIB_IPNET_TABLE2 */

typedef struct {                                                   /* MIB_IPFORWARD_ROW2 */
  uint64_t InterfaceLuid;
  DWORD InterfaceIndex;
  iphlp_ip_address_prefix DestinationPrefix;
  iphlp_sockaddr_inet NextHop;
  BYTE SitePrefixLength;
  DWORD ValidLifetime;
  DWORD PreferredLifetime;
  DWORD Metric;
  DWORD Protocol;                                                  /* NL_ROUTE_PROTOCOL */
  BYTE Loopback, AutoconfigureAddress, Publish, Immortal;
  DWORD Age;
  DWORD Origin;                                                    /* NL_ROUTE_ORIGIN */
} iphlp_fwd_row2;

typedef struct { DWORD NumEntries; iphlp_fwd_row2 Table[1]; } iphlp_fwd_table2;     /* MIB_IPFORWARD_TABLE2 */

#define WTSI_TIMES 176   /* WTSINFOW: offset of ConnectTime, DisconnectTime, LastInputTime, LogonTime, CurrentTime */

#endif
