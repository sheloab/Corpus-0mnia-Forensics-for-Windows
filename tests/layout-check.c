/* Build-time check: the mirror structures in src/iphlp2.h must have the same size and offsets as the SDK header.
 * Compile only (no run): i686-w64-mingw32-gcc -fsyntax-only -I src -D_WIN32_WINNT=0x0601 -DWINVER=0x0601 tests/layout-check.c
 * A failed assertion stops the build. SPDX-License-Identifier: MIT OR GPL-2.0-or-later */
#include <winsock2.h>
#include <ws2ipdef.h>
#include <netioapi.h>
#include <stddef.h>
#include "iphlp2.h"

#define SAME(a, b) _Static_assert((a) == (b), #a " differs from the SDK")
#define SAME_OFF(T, m, M, N) SAME(offsetof(T, m), offsetof(M, N))

SAME(sizeof(MIB_IPNET_ROW2), sizeof(iphlp_ipnet_row2));
SAME_OFF(MIB_IPNET_ROW2, Address, iphlp_ipnet_row2, Address);
SAME_OFF(MIB_IPNET_ROW2, InterfaceIndex, iphlp_ipnet_row2, InterfaceIndex);
SAME_OFF(MIB_IPNET_ROW2, InterfaceLuid, iphlp_ipnet_row2, InterfaceLuid);
SAME_OFF(MIB_IPNET_ROW2, PhysicalAddress, iphlp_ipnet_row2, PhysicalAddress);
SAME_OFF(MIB_IPNET_ROW2, PhysicalAddressLength, iphlp_ipnet_row2, PhysicalAddressLength);
SAME_OFF(MIB_IPNET_ROW2, State, iphlp_ipnet_row2, State);
SAME_OFF(MIB_IPNET_ROW2, Flags, iphlp_ipnet_row2, Flags);
SAME_OFF(MIB_IPNET_ROW2, ReachabilityTime, iphlp_ipnet_row2, ReachabilityTime);
SAME(sizeof(SOCKADDR_INET), sizeof(iphlp_sockaddr_inet));
SAME(offsetof(MIB_IPNET_TABLE2, Table), offsetof(iphlp_ipnet_table2, Table));

SAME(sizeof(MIB_IPFORWARD_ROW2), sizeof(iphlp_fwd_row2));
SAME_OFF(MIB_IPFORWARD_ROW2, InterfaceLuid, iphlp_fwd_row2, InterfaceLuid);
SAME_OFF(MIB_IPFORWARD_ROW2, InterfaceIndex, iphlp_fwd_row2, InterfaceIndex);
SAME_OFF(MIB_IPFORWARD_ROW2, DestinationPrefix, iphlp_fwd_row2, DestinationPrefix);
SAME_OFF(MIB_IPFORWARD_ROW2, NextHop, iphlp_fwd_row2, NextHop);
SAME_OFF(MIB_IPFORWARD_ROW2, SitePrefixLength, iphlp_fwd_row2, SitePrefixLength);
SAME_OFF(MIB_IPFORWARD_ROW2, Metric, iphlp_fwd_row2, Metric);
SAME_OFF(MIB_IPFORWARD_ROW2, Protocol, iphlp_fwd_row2, Protocol);
SAME_OFF(MIB_IPFORWARD_ROW2, Origin, iphlp_fwd_row2, Origin);
SAME(sizeof(IP_ADDRESS_PREFIX), sizeof(iphlp_ip_address_prefix));
SAME(offsetof(MIB_IPFORWARD_TABLE2, Table), offsetof(iphlp_fwd_table2, Table));

SAME(AF_INET6, 23);
SAME(NlnsUnreachable, 0);
SAME(NlnsIncomplete, 1);
SAME(NlnsProbe, 2);
SAME(NlnsDelay, 3);
SAME(NlnsStale, 4);
SAME(NlnsReachable, 5);
SAME(NlnsPermanent, 6);
SAME(offsetof(SOCKADDR_IN6, sin6_addr), 8);
SAME(offsetof(SOCKADDR_IN6, sin6_scope_id), 24);

/* drives.inc: the same disk structures in both widths */
#include <winioctl.h>
#include <stddef.h>
_Static_assert(sizeof(STORAGE_PROPERTY_QUERY) == 12 && sizeof(STORAGE_DEVICE_NUMBER) == 12 && offsetof(STORAGE_DEVICE_DESCRIPTOR, RawDeviceProperties) == 36, "storage query layout");
_Static_assert(offsetof(DISK_GEOMETRY_EX, DiskSize) == 24 && offsetof(DISK_GEOMETRY_EX, Data) == 32, "disk size layout");
_Static_assert(sizeof(PARTITION_INFORMATION_EX) == 144 && offsetof(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry) == 48 && offsetof(PARTITION_INFORMATION_EX, PartitionLength) == 16, "partition list layout");

/* live2.inc, live3.inc: session times and adapter addresses */
#include <wtsapi32.h>
#include <iphlpapi.h>
SAME(offsetof(WTSINFOW, ConnectTime), WTSI_TIMES);
SAME(offsetof(WTSINFOW, DisconnectTime), WTSI_TIMES + 8);
SAME(offsetof(WTSINFOW, LastInputTime), WTSI_TIMES + 16);
SAME(offsetof(WTSINFOW, LogonTime), WTSI_TIMES + 24);
SAME(offsetof(WTSINFOW, CurrentTime), WTSI_TIMES + 32);
SAME(offsetof(WTS_CLIENT_ADDRESS, Address), 4);
SAME(sizeof(WTS_CLIENT_ADDRESS), 24);
SAME(offsetof(struct sockaddr_in, sin_addr), 4);
