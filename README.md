# xlat464: eBPF 464XLAT for Linux (NAT64 and CLAT)

Both translators of 464XLAT (RFC 6877) in one program, written entirely in
Rust: a stateful NAT64 (RFC 6052, RFC 7915) for routers, and a
[CLAT](#clat-ipv4-on-an-ipv6-only-host) that gives the programs of an
IPv6-only host IPv4 through a NAT64. The eBPF data path uses [aya]; the
control plane is a small daemon, `xlat464`. Which of the two it is follows
from its configuration. This document describes the NAT64 first.

Every IPv6 client gets its own IPv4 address from a private pool. Translated
packets then pass through the kernel's IPv4 stack, so routing, conntrack,
the nftables firewall and masquerading apply to them as to any other IPv4
packet:

```
 IPv6 client ──► lan0 TC ingress: IPv6 → IPv4 (src = pool address)
                 ──► IPv4 stack: firewall, conntrack, masquerade ──► WAN

 WAN ──► IPv4 stack: de-masquerade, route "pool via lan0"
         ──► lan0 TC egress: IPv4 → IPv6 ──► FIB lookup ──► client
```

Packets whose translation needs the whole datagram take a slow path:
fragmented ICMP, IPv4 UDP without a checksum that is fragmented or longer than
the data path checksums (9216 bytes), and ICMP errors whose RFC 4884 extension
must move. The data path copies them to the daemon, which reassembles,
translates and refragments them as needed and sends the result back through
a TAP device (`xlat464-slow` unless configured otherwise). A TC program on that
device delivers IPv4 as if it had been received on the LAN interface the
original packet arrived on, and IPv6 directly to the client. Translated packets therefore take the same route
through the firewall on both paths.

The same programs also serve the other end of 464XLAT: on an IPv6-only host
they act as a [CLAT](#clat-ipv4-on-an-ipv6-only-host), which gives the host's
programs IPv4 through the network's NAT64.

## Status

The programs load and pass the verifier on Linux 7.3. All 46 end-to-end tests
pass in the test harness (see [Testing](#testing)), and the host-side unit
tests pass. The translator has not yet run on production hardware.

## Requirements

* Linux 6.6 or later (TCX attachment), with BTF.
* bpffs mounted at `/sys/fs/bpf`.
* The `tun` module, for the slow path (loaded on demand by systemd's static
  device nodes on most distributions).
* LAN interfaces: any number, each Ethernet or a layer-3 device such as
  WireGuard or PPP, each with its own pool (see
  [Several LAN interfaces](#several-lan-interfaces)).
* Build: Rust 1.98 or later with the standard library's sources (`rust-src`),
  and `bpf-linker`. With rustup, `rust-toolchain.toml` pins and installs the
  toolchain; no nightly toolchain is needed.

## Build and install

```sh
cargo install bpf-linker
cargo build --release            # also builds the eBPF object
install -m 0755 target/release/xlat464 /usr/local/bin/xlat464
install -d -m 0700 /etc/xlat464
install -m 0600 dist/nat64.example.toml /etc/xlat464/nat64.toml   # then edit
install -m 0644 dist/xlat464-nat64.service /etc/systemd/system/
xlat464 check && systemctl enable --now xlat464-nat64
```

### Arch Linux package

`packaging/arch` builds a package from the commit that is checked out:

```sh
cd packaging/arch
makepkg --syncdeps --clean       # runs the unit tests and the stack check
pacman -U xlat464-*.pkg.tar.zst
```

A release is built from its tag, with the release's own version number:

```sh
git clone --branch v0.2.3 https://github.com/Athelionas/xlat464.git
cd xlat464
packaging/aur.sh https://github.com/Athelionas/xlat464.git
cd packaging/aur
makepkg --syncdeps --clean
pacman -U xlat464-*.pkg.tar.zst
```

The releases page of the repository offers the same package ready-made,
and for other x86-64 distributions with glibc an archive of the program
with the units and example configurations of the manual installation:

```sh
gh attestation verify xlat464-0.2.3-1-x86_64.pkg.tar.zst --repo Athelionas/xlat464
pacman -U xlat464-0.2.3-1-x86_64.pkg.tar.zst
```

These files are built from the tag by the repository's release workflow
(`.github/workflows/release.yml`) and signed with a GitHub artifact
attestation: a Sigstore signature that names the commit and the workflow
run that produced the file, made with an identity that exists only for that
run, so there is no signing key that could be lost or stolen. `gh
attestation verify` (GitHub CLI) checks it; `SHA256SUMS` alone detects a
damaged download, not a replaced file. The signature says where a file was
built, not that it is fit for a purpose: a downloaded binary remains a
third-party component, and it rests on GitHub's build service and the
public Sigstore service. Where that does not suffice, build from the
source as above. The program is reproducible: `packaging/binaries.sh`
builds the same archive, byte for byte, from the tag, which allows
checking the published one independently.

It installs `/usr/bin/xlat464`, both units (`xlat464-nat64.service` and
`xlat464-clat.service`), this document and the example configurations under
`/usr/share/doc/xlat464`, and an empty `/etc/xlat464` (mode 0700). No
configuration is installed, because which file exists decides the role of
the host; the installation message names the two commands for each role.

* The build uses the distribution's `rust` and `rust-src` packages, or
  rustup with the toolchain pinned in `rust-toolchain.toml`. It downloads the
  crates of the lock files while preparing, and then builds and tests
  without network access.
* `packaging/aur.sh URL` writes the package definition of a published
  release (`PKGBUILD`, `.SRCINFO`, install script): the same definition,
  taking the source from the tag `v<version>` of a public repository. This
  variant was built in a clean container with the distribution's packages
  only, the build step without network, and the resulting package passed
  the end-to-end suite.
* The binary contains no path of the build host. The package's `.BUILDINFO`
  records the build directory and the packager as makepkg always does; set
  `BUILDDIR` and `PACKAGER` in `makepkg.conf` if that matters.
* An upgrade does not touch a running translator; pacman reports which
  service still runs the previous version. `systemctl reload` then starts
  the new version in place, and clients keep their connections. The
  exception is an upgrade from 0.1.0, which cannot reload: it must be
  restarted, and pacman says so.
* After a manual installation, remove `/usr/local/bin/xlat464` and the units
  in `/etc/systemd/system`: both take precedence over the package's files.
  `/etc/xlat464` is kept as it is.
* `harness/run.sh run /work/harness/guest/package.sh` installs the built
  package in the test VM, checks its files and units, and runs the
  end-to-end suite with the installed binary.
* `harness/run.sh units` boots systemd in the test VM and runs both
  installed units with their sandbox, in the namespaces of the test
  topology: traffic through the NAT64 and the CLAT, the slow path,
  discovery from router advertisements, `status`, a reload that keeps the
  bindings, and a clean stop.
* The package is not signed. Install it only from a build you made or whose
  origin you can verify (for example a signed local repository).

## Configuration

See `dist/nat64.example.toml`. The configuration is validated completely
before anything in the kernel is changed. The main rules:

| Key | Rule |
|---|---|
| `interface` | The LAN interface the clients are connected to. At the top level it is the default for every `[[translation]]` that names none; a section can name its own. Up to 8 interfaces in total. |
| `tap_name` | Name of the slow path's TAP device, `xlat464-slow` by default. Must not be a LAN interface. |
| `[[translation]]` | One or more sections, each with a `prefix` and a `pool` for one interface. Their number is limited only by memory and by the daemon's open files, one per section (1024 by default under systemd). Pools must not overlap. Prefixes must not overlap on the same interface; different interfaces may use the same prefix. |
| `prefix` | Length 32/40/48/56/64/96. Bits 64–71 must be zero. |
| `pool` | /16 to /32. Must not contain loopback, link-local, multicast or reserved addresses. The first and the last address of a pool are never assigned (except in a /31 or /32), because some hosts and firewalls refuse a peer whose address looks like a network or broadcast address: a /24 serves 254 clients. |
| `allow_non_global` | Per section. Only allowed with a network-specific prefix (RFC 6052 §3.1). |
| `allowed_sources` | Required: up to 64 client prefixes, which apply on every interface and must not overlap any NAT64 prefix, and/or `"on-link"` (see [Client prefixes](#client-prefixes)). |
| `mapping_timeout_secs` | At least 60 and at least the longest conntrack timeout (see below). |
| `[[static_binding]]` | An assignable pool address of any section; at most one per client and section. |

A client gets one address from the pool of each section it uses. The interface
a packet arrives on and the prefix of its IPv6 destination select the section;
the pool address of a reply selects the prefix it is translated back into. A client can reach another client
through its pool address (hairpinning).

### Several LAN interfaces

Every LAN interface has its own pool. Clients on an Ethernet LAN and on a
WireGuard tunnel, for example, are configured as two sections, which may use
the same prefix:

```toml
allowed_sources = ["2001:db8:1::/64", "2001:db8:77::/64"]

[[translation]]
interface = "lan0"
prefix = "64:ff9b::/96"
pool = "10.64.0.0/24"

[[translation]]
interface = "wg0"
prefix = "64:ff9b::/96"
pool = "10.64.1.0/24"
```

Each pool is routed to its own interface, so the kernel's IPv4 stack sees
every client where it really is:

* The pool route carries the MTU of its interface (minus 28). Path-MTU
  discovery and an MSS clamp by route MTU are therefore exact per interface.
* Translated packets enter the IPv4 stack on the interface the client sent
  them to, and replies leave through the interface their pool is routed to.
  Firewall rules that match the input or output interface work as for any
  other traffic, as does strict reverse-path filtering. This also holds for
  packets that take the slow path.
* A reply is delivered only through the interface of its pool. If the client
  is no longer reachable there, the reply is dropped (`dropped_no_route`).
* Clients on different interfaces reach each other through their pool
  addresses, like clients on the same interface (hairpinning).
* A client that moves to another interface gets an address from that
  interface's pool; its connections through the translator do not move.
* Firewall rules for a pool (masquerade, MSS clamp) are needed once per pool.
  Pools chosen from one larger block, as above, can share a rule that matches
  the block.

The programs are attached to devices, not names, and tunnel and PPP
interfaces come and go. The daemon follows them:

* While a configured interface does not exist, or IPv4 forwarding is off on
  it, the daemon translates on the others and says so in the log. An
  interface name that is mistyped therefore gives a warning, not an error.
* When an interface is removed, replaced or created, the daemon starts the
  data path again for the interfaces that exist then. Translation pauses for
  a fraction of a second on all of them.
* Clients keep their pool addresses through this, also those of an interface
  that was away, so connections continue once the interface is back.

### Several instances

Independent instances can run side by side, each with its own configuration
file. Each needs its own `tap_name`, `pin_dir`, NAT64 prefixes, pools and LAN
interfaces. One instance with several interfaces is normally preferable: it
shares the bindings table, the status output and the slow path.

### Conntrack timeouts and address reuse

A pool address is reused after its binding has been idle for
`mapping_timeout_secs`. If conntrack kept an entry longer than that, replies
to the previous client's connections would be delivered to the next client.
That is a confidentiality issue. `xlat464 check` and `xlat464 run` therefore
refuse to start while any `net.netfilter.nf_conntrack_*timeout*` sysctl
exceeds the mapping timeout.

Linux keeps established TCP entries for 5 days by default, so in practice you
should set, for example:

```sh
# /etc/sysctl.d/90-xlat464.conf
net.netfilter.nf_conntrack_tcp_timeout_established = 7200
```

Timeouts set per rule with nftables `ct timeout` objects cannot be checked
automatically. Keep them below the mapping timeout as well.

The timeout protects bindings that expire. A stop, a crash, or a reload
after which a client is no longer allowed discards bindings at once, while the kernel keeps the
conntrack entries of their pool addresses. Whenever the translator starts
translating, it therefore removes every IPv4 conntrack entry that names a
pool address without a binding (over netfilter's netlink interface, which
needs `CAP_NET_ADMIN`), before it routes the pools. Entries of bindings
that were kept stay, and so do their connections. The log states how many
entries were removed, never which. If the removal fails, the translator
logs a warning and runs: check then that no entries of the pools are left
(`conntrack -L`), or remove them (`conntrack -D -s <pool>`).

A packet for a pool address without a binding is discarded without a
reply, like one for a host that has left the network, and is counted as
`dropped_no_binding`. What sent it retransmits a few times and gives up:
typically the remote end of a connection whose client lost its binding in
a restart. This is the handling RFC 6146 gives an IPv4 packet without a
binding: UDP and ICMP queries are dropped, and the ICMP error is optional
(§3.5.1, §3.5.3); TCP segments other than a SYN are discarded silently
(§3.5.2.2). For a TCP SYN the translator applies the security policy of
§3.5.2.2 that silently drops connections initiated from the IPv4 side: it
does not hold the SYN for 6 seconds and then answer with an ICMP Port
Unreachable error, which would tell a scanner which pool addresses are
unassigned. Only a client's own packet creates a binding.

### Client prefixes

Only clients within `allowed_sources` get a pool address. A network whose
client prefix is fixed lists it:

```toml
allowed_sources = ["2001:db8:1::/64"]
```

Where the prefix is delegated by a provider and changes (DHCPv6 prefix
delegation), use `"on-link"` instead of listing it:

```toml
allowed_sources = ["on-link"]
```

Each LAN interface then translates for the prefixes of its own global IPv6
addresses, up to 16 per interface: an interface with the address
`2001:db8:1::1/64` serves `2001:db8:1::/64`. The daemon follows address
changes within a second and re-reads the addresses every 30 seconds. An
on-link prefix is valid only on its interface, so a client on one LAN cannot
use a prefix of another. A client that already has a pool address keeps it
until the binding expires, also when its prefix is withdrawn. Prefixes that
are routed to the LAN without the router having an address in them are not
on-link in this sense and must be listed. The log reports how many prefixes
are followed, not which.

The clients' source address towards the NAT64 prefix must be covered:

* A host with several addresses chooses by RFC 6724. Towards a NAT64 prefix
  in unique local space (`fd00::/8`) it prefers a unique local source, and
  towards any other prefix a global one.
* **Android starts its CLAT only with a global source address.** On a LAN
  that announces both a unique local and a global prefix, a unique local
  NAT64 prefix therefore keeps 464XLAT from starting: DNS64 works, IPv4
  literals and IPv4-only applications do not. Either announce no unique local
  prefix on such a LAN, or use a NAT64 prefix outside `fd00::/8`.
* Android sends its translated traffic from its global address, so the
  delegated prefix has to be an allowed source; `"on-link"` does that.

### Choosing the NAT64 prefix

Avoid a unique local prefix (`fd00::/8`) for the NAT64, also on a LAN without
unique local addresses. With DNS64 every IPv4-only name resolves into the
NAT64 prefix, and browsers classify unique local addresses as the local
network: Chrome then asks for permission to access the local network on
public websites that load anything from an IPv4-only host. Use instead:

* `64:ff9b::/96`, the well-known prefix, if the clients need no private IPv4
  destinations through the NAT64 (RFC 6052 forbids them on this prefix), or
* a /96 from `64:ff9b:1::/48`, the local-use range of RFC 8215, which also
  permits private destinations (`allow_non_global`). Observed with Chrome 159:
  no permission request with `64:ff9b:1::/96`.

When changing the prefix of a running network, keep the old one as a second
translation for a while: clients hold cached DNS64 answers and a learned
PREF64 for their lifetimes.

## Router setup around the translator

The translator handles packet translation only. The rest of an IPv6-only
network needs the following.

1. **Kernel settings** (checked at start-up, never changed by the daemon):
   `net.ipv4.ip_forward = 1`, and IPv6 forwarding on the LAN interfaces.
   The daemon refuses to start while GRO may build packets above 64 KiB
   ("BIG TCP", `gro_max_size` / `gro_ipv4_max_size` above 65536), because the
   other protocol cannot express them.
2. **nftables**: masquerade the pool towards the WAN, allow forwarding, and
   clamp the TCP MSS for replies towards the pool:
   ```
   table ip nat64 {
       chain postrouting {
           type nat hook postrouting priority srcnat;
           oifname "wan0" ip saddr 10.64.0.0/24 masquerade
       }
       chain forward {
           type filter hook forward priority mangle;
           oifname "lan0" ip daddr 10.64.0.0/24 tcp flags syn tcp option maxseg size set rt mtu
       }
   }
   ```
3. **DNS64**: synthesise AAAA records with the same prefix, for example in
   Unbound: `module-config: "dns64 validator iterator"` and
   `dns64-prefix: 64:ff9b::/96`.
4. **PREF64** (RFC 8781) in router advertisements, so that clients with a CLAT
   (Android, iOS, macOS, Windows 11) can use IPv4-only applications and IPv4
   literals through 464XLAT. With radvd: `nat64prefix 64:ff9b::/96 {};`.
5. For dual-stack LANs moving to IPv6-only: DHCPv4 option 108
   ("IPv6-only preferred", RFC 8925).
   A client that honours the option depends on the DNS servers of the router
   advertisement alone. Advertise one with a global or unique local address,
   not only the router's link-local address: observed with an Android 10
   device, which had no name resolution with a link-local server only.

Firewall rules at the link layer need care. The ingress program turns a
client's IPv6 packet into an IPv4 packet in place, before netfilter's `netdev`
ingress hook and the bridge hooks see it: there, translated traffic is IPv4
with the client's MAC address and a pool source address. A rule meant to deny
a device IPv4 must therefore spare the pool (`ip saddr != 10.64.0.0/24`), or
it also drops what the translator made of the device's IPv6.

The daemon installs and removes the following itself, for every section
(`<lan>` is the section's interface):

* an `unreachable <prefix>` route, so that rejected packets get an ICMPv6 error;
* the route `<pool> via inet6 <prefix address> dev <lan> onlink mtu <lan MTU − 28>`
  (on layer-3 devices simply `<pool> dev <lan> mtu <lan MTU − 28>`);
* on Ethernet, a permanent neighbour entry for that gateway.

It also creates the TAP device (`tap_name`; non-persistent: the kernel removes
it when the daemon exits). It checks the LAN interfaces every 30 seconds and
updates the pool routes of an interface when its MTU changes.

### Network managers

A network manager regards these routes as foreign. systemd-networkd removes
foreign routes whenever it configures an interface (at start-up, on
`networkctl reload` or `reconfigure`, after a package upgrade). The daemon
listens for the removal of its routes and neighbour entries and installs them
again within a second; translation is interrupted for that time, and
established connections continue. The end-to-end suite runs the translator
next to systemd-networkd (`network_manager`).

Do not let the network manager configure the TAP device: no `.network` file
should match `tap_name`.

## CLAT: IPv4 on an IPv6-only host

On a network that offers a NAT64 but no IPv4 (RFC 8925), programs that open
IPv4 sockets or use IPv4 literals need a customer-side translator (CLAT,
RFC 6877; the pair is called 464XLAT). With a `[clat]` section the daemon is
one, for the host it runs on:

```toml
tap_name = "clat"
pin_dir = "/sys/fs/bpf/clat"

[clat]
interface = "eth0"          # the uplink
# prefix = "64:ff9b::/96"   # the network's NAT64 prefix; discovered if absent
```

```
 program ──► IPv4 stack: default route via the uplink, source 192.0.0.1
             ──► uplink TC egress: IPv4 → IPv6 (source = CLAT address,
                 destination = prefix + IPv4 address) ──► NAT64

 NAT64 ──► uplink TC ingress: IPv6 → IPv4 (to the CLAT address only)
           ──► IPv4 stack ──► program
```

The translation is stateless: there are no pools, bindings or allowed
sources, and a `[clat]` section excludes `interface`, `allowed_sources`,
`[[translation]]` and `[[static_binding]]`. The daemon sets up, and removes
when it stops:

* `192.0.0.1/32` on the uplink. This address and the next hop below are
  from the range reserved for the purpose (RFC 7335) and never leave the
  host. It is on the uplink because masquerading takes the address of the
  outgoing interface: what the host forwards and masquerades for containers
  or tethered devices then leaves from this address too, and is translated.
* An IPv4 default route through the uplink with metric 2048 and the uplink's
  MTU less 28, so that translated packets fit. IPv4 that the network does
  provide (a route with a lower metric) takes precedence.
* The CLAT address on the uplink: by default a random address in the on-link
  prefix of one of the uplink's global addresses, so the router needs no
  configuration. Towards a unique local NAT64 prefix a unique local prefix is
  preferred, otherwise a global one, as hosts choose their own source
  addresses (RFC 6724). The address is deprecated, so that the host never
  uses it for its own IPv6 traffic, and has a lifetime of five minutes, which
  the daemon keeps renewing: it does not outlive a daemon that crashed.

The NAT64 must translate for the CLAT address; with this project's translator
as the NAT64, `allowed_sources = ["on-link"]` covers it.

### Discovery of the NAT64 prefix

Without `prefix`, the daemon learns it from the network and translates only
while the network announces one. On a network without NAT64 it waits and
changes nothing on the host.

* **Router advertisements** (PREF64, RFC 8781). The daemon listens on the
  uplink itself, with a raw ICMPv6 socket that receives router
  advertisements only, so it depends on no network manager. It solicits an
  advertisement when it starts looking. A prefix is used for the lifetime
  its router gives it, and translation ends when that runs out or the router
  withdraws it. With several prefixes, the one in use stays in use as long
  as it is announced.
* **DNS64** (RFC 7050). While no router advertises a prefix, the daemon asks
  the system resolver for `ipv4only.arpa` and takes the prefix from a
  synthesised answer; it asks again every five minutes. An advertised
  prefix takes precedence (RFC 8781 §5). `dns64 = false` switches this
  source off.

The log names the source of a prefix and its length, not the prefix: a
network-specific prefix is part of the subscriber's delegated prefix.

Trust: a router advertisement is trusted as much as the routes and addresses
the host already takes from it; advertisements that crossed a router or do
not come from a link-local address are ignored (RFC 4861 §6.1.2), and at most
16 prefixes are remembered. A DNS64 answer cannot be authenticated
(RFC 7050 §3.1): whoever can forge the resolver's answers can direct the
host's IPv4 traffic to a translator of their choice. On networks where that
matters, set `dns64 = false` or configure the prefix.

### Changing networks

A host moves between networks, and none of that stops the daemon. It
translates while the uplink exists, is up, has a global address and a NAT64
prefix is known, and waits for whatever is missing:

* **No interface.** The uplink may be absent when the daemon starts, and may
  be removed and created again; the daemon looks for it every two seconds.
* **Link down.** While the uplink is down the daemon waits for it. When the
  link only drops for a moment and comes back, as between two access points
  of one wireless network, translation is not interrupted: a discovered
  prefix then has ten seconds to be confirmed by a router advertisement,
  which the daemon solicits, or by DNS64.
* **No route.** Without an IPv6 route to the NAT64 prefix through the
  uplink, the kernel would drop what the CLAT translates. The daemon then
  withdraws the IPv4 it offers, so that programs fail at once instead of
  timing out, and waits for the route.
* **No address.** When the prefix of the CLAT address leaves the uplink, the
  host has left the network: translation ends and discovery starts again. If
  a prefix is announced before the uplink has its address, the daemon waits
  for the address.
* **The CLAT address** is the same whenever the host is on the same network,
  so the NAT64 still knows it after an interruption. On another network it
  is another, so the host cannot be recognised by it. The daemon remembers
  the identifiers of the last eight networks, in memory only.

`xlat464 status` says which of these the daemon is waiting for; while it
translates, it shows the counters.

### Running it

`dist/xlat464-clat.service` runs the CLAT with `/etc/xlat464/clat.toml`. Without
`--config`, `xlat464 status` and the other commands read
`/etc/xlat464/nat64.toml`, or `clat.toml` if only that exists. It
differs from the router's unit in two points that discovery needs:
`CAP_NET_RAW` for the ICMPv6 socket, and the address families `AF_INET` and
`AF_INET6` for that socket and the resolver. It does not wait for the
network to be online: the daemon waits for what it needs.

### Limitations

* Moving between two networks that give the host the same address prefix
  but have different NAT64 prefixes, without the link going down, is noticed
  when a router of the new network advertises its prefix, which routers do
  every few minutes: the old prefix then holds only if its router confirms
  it within ten seconds. With DNS64 alone it is noticed at the next query,
  after at most five minutes.
* Connections through the CLAT do not survive a change of network, as with
  any change of address.
* IPv4 that the host forwards is translated only if it is masqueraded, so
  that it leaves from 192.0.0.1. Packets with other source addresses that
  take the CLAT's route are discarded on an Ethernet uplink and counted
  (`dropped_foreign_source`). On a layer-3 uplink they are sent to the peer
  untranslated.
* On WireGuard, the peer must accept the CLAT address: its allowed
  addresses have to cover the on-link prefix, or the address is configured.
  Layer-3 uplinks carry no router advertisements, so discovery there relies
  on DNS64.

`dist/clat.example.toml` is a complete example. The kernel settings a router
needs (forwarding, conntrack timeouts) do not apply and are not checked.

## Operation

```sh
xlat464 status      # counters and active bindings
xlat464 reload      # start again in place, keeping the bindings
journalctl -u xlat464-nat64
```

Counters distinguish **rejected** packets from **dropped** ones:

* **Rejected:** source not allowed, forbidden destination, pool exhausted, or
  an unsupported packet. The packet is handed back to the IPv6 stack, which
  answers it with ICMPv6 "destination unreachable".
* **Dropped:** malformed packets, ICMP messages without a translation, or
  kernel helper failures.

`punted_to_slow_path` counts fragments handed to the daemon, and
`dropped_slow_path_busy` those lost because its queue was full. The daemon
logs a summary of the slow path's results when it stops.

`xlat464 reload`, `systemctl reload xlat464-nat64` or SIGHUP starts the
daemon again in place:
it reads the configuration as it is then, and executes its program file,
which after an upgrade is the new version. The clients of a NAT64 keep
their pool addresses, and with them their connections; translation pauses
for a fraction of a second. A binding is not kept if its pool address is
no longer in a pool, or its client no longer in `allowed_sources`. If the
configuration is not valid, the daemon says so and translates on as before.
The bindings pass from the old process to the new one in memory only.
`xlat464 reload` validates the configuration itself first and reports what
is wrong with it on the terminal; the other two leave that to the daemon's
log. It finds the daemon through the process ID the daemon records in
`/run/xlat464` (root only), and signals it only if that process is still a
translator.
`systemctl restart`, like a stop, discards them: clients then get new pool
addresses, and connections through the translator break. The conntrack
entries of those connections are removed at the next start (see "Conntrack
timeouts and address reuse").

If the daemon stops or crashes, the kernel detaches the TCX links. The daemon
removes its routes and map pins when it stops; a crash leaves the routes and
pins in place, and the next start replaces or removes them.

## Protocol constraints

These follow from the protocols, not from the implementation:

* Jumbograms and BIG TCP super-packets (IPv6 payload length 0, RFC 2675) are
  rejected: an IPv4 packet cannot exceed 65,535 bytes. The daemon therefore
  refuses to start while GRO may build them (see [Requirements](#requirements)).
* Fragmented ICMP *errors* are not reassembled: conforming senders never
  fragment them, because ICMPv6 errors fit the minimum MTU (RFC 4443 §2.4) and
  ICMPv4 errors 576 bytes (RFC 1812 §4.3.2.3). Translated errors keep to the
  same limits.
* Fragments of one IPv4 UDP datagram without a checksum are recognised as such
  for 15 seconds, the reassembly timeout.
* The translator maps addresses, not ports, and leaves ports and sessions
  to the kernel's NAT44 behind it: it does not implement the binding and
  session tables of RFC 6146. Where that RFC says how to treat a packet
  without a binding, the translator follows it (see "Conntrack timeouts
  and address reuse").
* Fragmented IPv6 packets with an extension header behind the Fragment header
  are rejected. That header exists in the first fragment only, so removing it
  would shift the data against the offsets of the other fragments.

## Testing

```sh
cargo test                       # host-side unit and checksum tests
harness/run.sh e2e               # end-to-end tests
harness/run.sh units             # the packaged systemd units, sandbox included
harness/run.sh bench             # benchmark
harness/run.sh shell             # interactive shell in the test VM
tools/coverage.sh [--e2e]        # line coverage of the unit tests, and of the end-to-end suite
```

The harness needs podman and KVM, but no root privileges. It builds an Arch
Linux image containing a kernel, and the test tools. It then boots that kernel in QEMU, with the image as the read-only root file system and the repository mounted at
`/work`. Inside the VM, three network namespaces form an IPv6-only client, the
router and an IPv4-only server. In the `clat` tests the client runs the
translator as a CLAT against the router's NAT64, the complete 464XLAT path.
Only documentation addresses are used. Results
are written to `harness/out/`.

The unit tests cover the code that needs no kernel: addressing, checksums,
the header and ICMP translation tables, the configuration, the slow path
from a punted record to the frames it sends, discovery, the handover of a
reload and the checks of kernel settings. What loads programs, changes
routes or reads maps is covered by the end-to-end suite, and the eBPF
programs by that suite alone. `tools/coverage.sh` measures both for the
daemon and the shared crate: the unit tests execute 75 % of the lines,
and together with the end-to-end suite 97 %.

Every pull request and every commit on `main` is checked by
`.github/workflows/ci.yml`: formatting, clippy, the release build, the
stack depth of the eBPF programs and the unit tests in a fresh Arch Linux
container (`tools/ci.sh`, which runs the same locally), then the end-to-end
suite in the virtual machine on the runner.

### End-to-end results (Linux 7.3.9)

| Test | Result |
|---|---|
| clat | pass |
| clat_carrier_loss | pass |
| clat_configured_address | pass |
| clat_discovers_dns64 | pass |
| clat_discovers_pref64 | pass |
| clat_forwarding | pass |
| clat_link_down | pass |
| clat_other_network | pass |
| clat_prefix_withdrawn | pass |
| clat_unmasqueraded | pass |
| clat_uplink_replaced | pass |
| clat_waits_for_address | pass |
| clat_waits_for_route | pass |
| clat_wireguard | pass |
| fragments_behind_extension_header_rejected | pass |
| hairpin | pass |
| hop_limit_exceeded | pass |
| icmp_echo | pass |
| icmp_echo_fragmented | pass |
| icmp_error_extension_to_ipv4 | pass |
| icmp_error_extension_to_ipv6 | pass |
| lan_appears_later | pass |
| lan_replaced | pass |
| many_sections | pass |
| mixed_lans | pass |
| network_manager | pass |
| on_link_sources | pass |
| pmtud_ipv4_hop | pass |
| pmtud_towards_client | pass |
| port_unreachable_to_ipv4 | pass |
| rejected_destination | pass |
| rejected_source | pass |
| reload | pass |
| stale_conntrack_entries | pass |
| status_and_shutdown | pass |
| tcp_gso_iperf | pass |
| tcp_transfer | pass |
| two_domains | pass |
| udp | pass |
| udp_fragmented | pass |
| udp_fragments_out_of_order | pass |
| udp_zero_checksum | pass |
| udp_zero_checksum_fragmented | pass |
| udp_zero_checksum_jumbo | pass |
| unbound_pool_address_is_silent | pass |
| wireguard_lan | pass |

### Benchmark (Linux 7.3.9, KVM, veth pairs; 3 × 5 s, median)

| Metric | IPv6 routing | NAT44 | ours | ours, full configuration | 464XLAT |
|---|---|---|---|---|---|
| TCP upload, 1 stream (GSO) [Gbit/s] | 44.9 | 44.7 (100%) | 38.9 (87%) | 43.7 (97%) | 27.3 (61%) |
| TCP download, 1 stream (GSO) [Gbit/s] | 48.6 | 48.3 (99%) | 32.8 (67%) | 33.8 (69%) | 37.7 (77%) |
| TCP upload, 4 streams (GSO) [Gbit/s] | 49.8 | 46.1 (93%) | 43.2 (87%) | 43.4 (87%) | 27.9 (56%) |
| TCP upload, 1 stream, no offloads [Gbit/s] | 14.9 | 10.7 (72%) | 9.07 (61%) | 8.77 (59%) | 8.06 (54%) |
| UDP 64-byte datagrams [Mpps] | 0.249 | 0.105 (42%) | 0.0923 (37%) | 0.0919 (37%) | 0.0776 (31%) |
| UDP 1400-byte datagrams [Mpps] | 0.219 | 0.103 (47%) | 0.0930 (42%) | 0.0927 (42%) | 0.0773 (35%) |
| Flood-ping RTT, lower is better [µs] | 2.20 | 2.35 | 3.00 | 3.05 | 3.40 |

"Full configuration" is the same client with 8 LAN interfaces and 16
translations configured. Interfaces, prefixes and pools are found through
maps, whatever their number, and its results are within the run-to-run
variation of the single-translation case (which is also why one figure of
it can exceed the single translation's). A build with the earlier
lookups, which compared one entry after another, measured alternately with
this one, differed by no more than that variation in either configuration.

"464XLAT" is the client's IPv4 traffic translated twice: by this translator
as a CLAT on the client, and by it again as the NAT64 on the router. Compare
it with NAT44, which the same IPv4 traffic would otherwise take, and with
"ours", which is the second of its two translations alone. The CLAT costs a
download nothing measurable and an upload, which it translates on the
sending side, between a fifth and a third.

Percentages are relative to plain IPv6 routing. NAT44 (forwarding with
masquerade) is the cost a translator adds to at best. Absolute figures vary
between sessions by more than 10 %, so only columns of one run compare. The
CLAT mode shares the NAT64's programs; a build from before it, measured
alternately with the current one (`bench.sh -b`), differed by at most 3 % on
any metric, which is within the variation between runs. Profiling attributes
only about 4 % of CPU time to the translation programs and 1.5 % to FIB
lookups. The gap to plain routing therefore mostly reflects how the
veth-based test handles offloaded packets, and should be measured on real
NICs before drawing conclusions.

## Security and privacy

* **Personal data.** Bindings map client IPv6 addresses to pool addresses, so
  they are personal data under the GDPR.
  * They live only in kernel memory.
  * The map pins are readable by root only and are removed when the daemon
    stops.
  * Addresses are never logged; `xlat464 status` shows them only on request.
  * The mapping timeout limits how long a binding is retained.
* **Slow path.** Fragments are held in daemon memory only until their datagram
  is complete, and for at most 15 seconds. Their contents are never logged.
  Reassembly is bounded: at most 256 datagrams and 8 MiB at once, and
  the data path tracks at most 16,384 fragmented datagrams (LRU). Overlapping
  fragments discard the datagram (RFC 5722). Original checksums are verified
  before translation, so that a corrupted datagram never gains a valid
  checksum.
* **No open relay.** Only `allowed_sources` are translated. The data path also
  refuses unroutable destinations and, unless allowed, non-global
  destinations.
* **CLAT address.** It contains the prefix the network delegated to the
  subscriber, so it is never logged. Its interface identifier is random,
  differs between networks and between runs of the daemon, and says nothing
  about the host.
* **Least privilege.** The systemd unit grants only `CAP_BPF`,
  `CAP_NET_ADMIN` and `CAP_PERFMON`, and keeps the file system read-only.
  The CLAT's unit adds `CAP_NET_RAW`, for a socket that is filtered to
  router advertisements before it is bound.

### Third-party components

The daemon depends on these open-source crates, which need licence and
compliance review before use in regulated environments:

* aya, aya-ebpf and aya-build (MIT/Apache-2.0)
* rtnetlink and netlink-packet-route (MIT)
* tokio, futures, clap, serde, toml, env_logger, log, anyhow, rustix and libc (MIT/Apache-2.0)

Building needs `bpf-linker`, a Rust toolchain with `rust-src` (the
distribution's packages, or rustup's pinned toolchain, downloaded from
static.rust-lang.org), and the crates of `Cargo.lock` and of the standard
library's lock file from crates.io; the Arch package build does the same. These
downloads need the same review, and a regulated build environment should
take them from a reviewed mirror. `packaging/binaries.sh`, which builds the
files of a release, additionally needs bubblewrap.

The published binary files are built on GitHub Actions: GitHub's hosted
runners, the `archlinux:base-devel` container image from Docker Hub and
Arch Linux's packages in it, GitHub's own actions (`checkout`,
`upload-artifact`, `download-artifact`, `attest-build-provenance`, pinned
to commits), and the public Sigstore service for the signature, whose
transparency log is public. Verifying a signature needs the GitHub CLI.
Each of these is a third-party service or component in the sense above.

The checks of commits and pull requests (`.github/workflows/ci.yml`) run
on the same runners, container image and actions, without the signing
service. Their end-to-end job additionally installs QEMU and podman from
Ubuntu's packages on the runner and uses what the test harness downloads
(below). Measuring coverage (`tools/coverage.sh`) needs the `llvm-tools`
component of the Rust toolchain, a download from static.rust-lang.org. None
of this is part of a build or of the deployment.

The runtime uses no external service. The test harness, which is not part of
the deployment, downloads the `archlinux` base image from docker.io and Arch
Linux packages from the distribution's mirrors. These
downloads need review before the harness is used in a regulated build
environment.

## Licence

Copyright (C) 2026 Roland Ferenczy

xlat464 is free software: you can redistribute it and/or modify it under the
terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version (`LICENSE`). It is distributed in the hope that it will
be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

Two parts are under the GNU General Public License, version 2 or (at your
option) any later version, with the text in their directories:

* `xlat464-ebpf`, the programs that run in the kernel. The kernel is under
  version 2, and offers the helper functions these programs use only to
  programs under a licence compatible with it.
* `xlat464-common`, which is compiled into those programs.

The built daemon contains all three parts and is, as a whole, under version 3
or any later version.

[aya]: https://aya-rs.dev
