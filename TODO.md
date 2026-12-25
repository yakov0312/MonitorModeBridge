# Remaining work

Works on hardware: join (WPA2), DHCP, TAP up, ping to the gateway and the internet, clean shutdown.

## 1. Large packets (start here)
- Suspected: full-size packets from the TAP no longer fit the monitor interface once the 802.11, LLC, CCMP and radiotap bytes are added, so the kernel refuses them. Small pings work, TLS and downloads time out.
- Confirm: ping the gateway through the TAP with "don't fragment" set, 1400 bytes (should pass) and 1472 bytes (should fail). The log should say "Message too long".
- Goal: a full-size packet from the kernel must still fit after our headers are added.

## 2. Staying connected
- Notice when the AP kicks us or disappears (deauth, disassoc, no beacons), then take the TAP and its route down.
- Default route: don't beat a working wired connection.
- Group key change while connected, or broadcast stops working.
- Answer a repeated handshake message 3: our message 4 got lost.
- Lease renewal: the address on the TAP must follow the lease.
- Answer SA Query (PMF), refuse Block Ack requests.
- Follow the AP when it switches channel.

## 3. Cleanup
- Tell the AP when we leave.
- TAP setup: notice when a step fails instead of continuing without a device.
- addStation: tell "no free station slots" apart from other failures.
- Set DNS from the lease.

## Later
- IcmpManager: send pings, not only answer them.
- WPA3 (SAE).
- Several stations on different channels.
- Per-TID replay counters.
- Per-link worker pipeline (decrypt workers, then protocol-aware workers).
