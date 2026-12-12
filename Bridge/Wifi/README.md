# Wifi: 802.11 frames

`#include <Wifi/Wifi.h>`. Everything is in `namespace Wifi`. All types are values that own their memory, so there's nothing to `free`.

It allocates once per received frame (see Performance).

| Folder | Files |
|---|---|
| `Core/` | `Common`, `Frame`, `MacHeaderView`, `Radiotap`, `Tags` |
| `Management/` | `Bss`, `Beacon`, `Probe`, `Auth`, `Assoc`, `Action`, `Atim`, `TimingAdvertisement` |
| `Control/` | `Control` |
| `Data/` | `Data` |
| `Security/` | `Wpa`, `Ccmp` |

| Class | What |
|---|---|
| `Frame` | received frame (radiotap kept raw, FCS cut off) |
| `Radiotap` | radiotap parse (multi-word / per-antenna) and build |
| `Tags` | tagged parameters in one byte buffer: add / set / remove / find / iterate |
| `Bss` | what a beacon or probe response says |
| `Beacon` | beacon frames |
| `Probe` | `Probe::Request`, `Probe::Response` |
| `Auth` | authentication, and `Auth::Deauth` (deauth + disassoc) |
| `Assoc` | `Assoc::Request`, `Assoc::Response` (both also do reassociation) |
| `Wpa` | RSN/WPA elements, security flags, EAPOL-Key parse/build, handshake message |
| `Control` | `Ack`, `Cts`, `Rts`, `PsPoll`, `BlockAckRequest`, `BlockAck` |
| `Action` | action frames (and Action No Ack); `Action::saQuery` for PMF |
| `Atim` | ATIM (ad hoc power save) |
| `TimingAdvertisement` | timing advertisement |
| `Data` | data frames: `toAp`, `fromAp`, `null`; `etherType()` / `packet()` from LLC/SNAP |
| `Ccmp` | CCMP-128/256 and GCMP-128/256 encrypt / decrypt with the TK, PN and key id |

Every frame class has `create(...)`, `build()` → `std::vector<uint8_t>`, and `static parse(const Frame&)` → `std::optional`.

The IP layer carried in data frames is in `Bridge/Net` (`#include "Protocols/Link/Arp.h"
#include "Protocols/Network/Icmp.h"
#include "Protocols/Transport/Udp.h"
#include "Protocols/Application/Dhcp.h"`): `Arp`, `Ipv4`, `Udp`, `Icmp`, `Dhcp`.

```cpp
// DHCP Discover, encrypted, ready for Radio::sendPacket
const auto ip = Transport::Udp::create(Application::Dhcp::CLIENT_PORT, Application::Dhcp::SERVER_PORT, Application::Dhcp::discover(me, xid).build())
	.toIpv4(Network::ANY_ADDRESS, Network::BROADCAST_ADDRESS);
auto frame = Wifi::Data::toAp(bssid, me, Wifi::BROADCAST, static_cast<uint16_t>(Link::EtherType::Ipv4), ip.build(), 0);
frame.setSequence(seq++);
const auto bytes = Wifi::Ccmp::encrypt(frame.build(), cryptoManager.tk(), cipher, pn++);
```

## Things to know

- **`Tag` is a view.** `tags.find(...)` and iterating `tags` give you a `Tag` whose `data` is a `std::span` into the `Tags` buffer. It stays valid until that `Tags` (or the `Bss`/frame object holding it) is changed or destroyed. Use `tag->copy()` to keep the bytes.
- **`Frame::body()` and `bytes()` are views too**, valid while the `Frame` lives.
- **Radiotap is decoded on demand.** `Frame::parse` only reads the radiotap length and FCS flag. `frame.radiotap()` and `frame.signal()` do the full decode (about 100 ns), so call them only when you need them. `Bss` has no `signal` field; use `frame.signal()`.

## Performance

Measured on `WifiConnectionSniff.pcapng`, `-O2`, ns per frame (about 3x / 1.3x / 1.5x faster than libwifi was):

| | Wifi | allocations |
|---|---|---|
| parse any frame | ~55 | 1 |
| beacon → `Bss` | ~210 | 2 (3 when the SSID is longer than 15 chars) |
| build assoc request | ~85 | 2 |

How:
- `Tags` is one contiguous buffer, the exact bytes on the air, instead of one vector per tag. Parsing is one copy and building is one append.
- `Frame` keeps radiotap and the 802.11 frame in a single vector.
- Short lists (radiotap presence words, antennas, RSN suites, PMKIDs) are `StaticVector`s: fixed capacity, stored inline, no heap.
- `ByteWriter` appends whole fields at once. Byte-by-byte `push_back` inlined the vector's grow path everywhere and doubled the code size.

## Tests

```bash
cmake -B build -DMMB_BUILD_TESTS=ON && cmake --build build
./build/WifiTests        # or: ctest --test-dir build
```

- Generated frames are compared with the bytes libwifi produced, and every frame of `WifiConnectionSniff.pcapng` with what libwifi parsed from it (`Tests/WifiConnectionSniff.expected`). Both were recorded from libwifi before it was removed.
- Control / action / data frames and the IP packets are compared with bytes Wireshark decoded as the intended frame (checksums valid).
- CCMP/GCMP is checked against the IEEE 802.11 test vectors (CCMP-128/256, GCMP-128/256), and against Wireshark decrypting our frames with the TK.
