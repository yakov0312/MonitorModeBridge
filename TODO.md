# Remaining work

## Doesn't build yet
- `Stack/ApConnectionRef.*`: the old session code, kept only as a reference. Move what's still useful into `Connection/ApConnection`, then delete it.
- `Core/Manager`:
  - key `m_connections` by station MAC (not `ConnectionId`), and fix the `insert` call
  - delete the leftover `connectToNetwork(BasicNetworkInfo)`
- `Connection/ApConnection.h`:
  - forward-declare `Radio`
  - add a `UdpLayer` member after `IpLayer`
  - define `stop()`

## Wiring (ApConnection)
- link: `Arp` → ArpManager, `Ipv4` → IpLayer
- IpLayer: `Udp` → UdpLayer
- UdpLayer: port 68 → DhcpManager
- `m_wifiLink.setKeys(m_apJoiner.sessionKeys())` after joining
- register the link with `FrameDispatcher` and unregister it in `stop()`, plus `unregisterAllPacketReceivers()`
- make sure the AP MAC is known before the link is built (the joiner runs `connect()` in its constructor)
- connect the Radio's receive thread to `FrameDispatcher::dispatchFrame`

## Stack
- `IpLayer::handleIpv4Packet`:
  - call `isForUs`
  - drop fragments
  - deliver to the protocol receivers and "all" receivers under a shared lock (no direct DHCP call)
- `IpLayer::isForUs`:
  - compare `destinationIp` (not `stationIp`) with the broadcast address
  - add the subnet broadcast
- `IpLayer::handleIcmp`:
  - check the lease before using it (crashes before DHCP finishes)
  - give the reply an id
- `UdpLayer::handleUdpPacket`: still a TODO.
- DhcpManager:
  - send through `UdpLayer::sendUdp`
  - move the lease-renew worker inside it (sleep until T1/T2/expiry, woken when the lease changes)
- ArpManager: don't send the reply while holding the lock.
- FrameDispatcher: use `isMulticastMac` instead of comparing with broadcast; remove the unused `apMac`.
- SecureWifiLink: read `m_keys.pairwiseKey` under the lock.

## Later
- Choose TUN vs TAP (TAP recommended), then add Passive mode for ARP and DHCP (listen only).
- IcmpManager class (ping replies are inline for now).
- GTK rekey (a separate `setGroupKey`, `setKeys` resets the packet numbers).
- Per-TID replay counters.
- Deauth handling, keepalive.
- SAE (WPA3) handshake.
- Per-connection routing of management/EAPOL frames.
- Test whether the hardware ACKs frames to made-up station MACs.
- Per-link worker pipeline (decrypt workers → protocol-aware workers).
