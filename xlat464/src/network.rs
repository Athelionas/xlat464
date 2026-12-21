//! Routes and neighbour entries that steer traffic through the translator,
//! and the properties of the LAN interfaces it depends on.
//!
//! A domain's `<lan>` below is the LAN interface it serves.
//!
//! Per translation domain:
//!
//! * `unreachable <prefix>` (once per prefix): IPv6 packets the ingress
//!   program rejects continue to the IPv6 stack, which answers them with an
//!   ICMPv6 "destination unreachable" instead of forwarding them anywhere.
//! * `<pool> via inet6 <gateway> dev <lan> onlink mtu <mtu − 28>` (on layer-3
//!   devices simply `<pool> dev <lan> mtu <mtu − 28>`): the IPv4 stack sends
//!   replies for pool addresses to the LAN interface, where the egress
//!   program translates them. The route also satisfies reverse-path
//!   filtering for translated packets sourced from the pool. The MTU leaves
//!   room for the larger IPv6 header and a Fragment header.
//! * On Ethernet, a permanent neighbour entry for the gateway, so that the
//!   IPv4 stack never sends an ARP request for a pool address. Its link-layer
//!   address is never used: the egress program rewrites the Ethernet header
//!   after a FIB lookup. The gateway is the first address of the prefix; the
//!   kernel validates it against the `unreachable` route, which therefore
//!   goes first.
//!
//! As a CLAT (`[clat]`), on the host's uplink instead:
//!
//! * the address `192.0.0.1/32` on the uplink: the source of the host's
//!   translated traffic. On the uplink, not on a device of the daemon's own,
//!   because masquerading takes the address of the outgoing interface: what
//!   the host forwards for containers or tethered devices then leaves from
//!   this address too, and is translated;
//! * `default via 192.0.0.2 dev <uplink> onlink src 192.0.0.1 mtu <mtu − 28>`
//!   with a high metric (on layer-3 uplinks without the next hop): IPv4
//!   leaves through the uplink, where the egress program translates it,
//!   unless the network provides IPv4 of its own;
//! * on Ethernet, a permanent neighbour entry for that next hop, as above;
//! * the CLAT's IPv6 address on the uplink, so that the host answers
//!   neighbour discovery for it. It is deprecated, so the host never chooses
//!   it for its own IPv6 traffic, and has a short lifetime that the daemon
//!   keeps renewing, so it does not outlive a daemon that died.
//!
//! Network managers consider all of this foreign configuration.
//! systemd-networkd removes foreign routes whenever it (re)configures the
//! interface: [`Removals`] reports that, and [`Routing::restore`] puts them
//! back. The MTU is deliberately not locked (`mtu lock`): systemd-networkd
//! cannot remove a route with a locked metric, and then leaves the whole
//! interface unconfigured.

use std::{
    fs::File,
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use anyhow::{Context, Result, bail, ensure};
use futures::TryStreamExt;
use futures::{StreamExt, channel::mpsc::UnboundedReceiver};
use log::{info, warn};
use rtnetlink::{
    Handle, LinkUnspec, RouteMessageBuilder,
    constants::{
        RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_ROUTE, RTMGRP_IPV6_IFADDR, RTMGRP_IPV6_ROUTE, RTMGRP_LINK, RTMGRP_NEIGH,
    },
    packet_core::{NetlinkMessage, NetlinkPayload, Nla},
    packet_route::{
        AddressFamily, RouteNetlinkMessage,
        address::{AddressAttribute, AddressFlags, AddressScope, CacheInfo},
        link::{AfSpecInet6, AfSpecUnspec, In6AddrGenMode, LinkAttribute, LinkFlags, LinkLayerType, LinkMessage},
        neighbour::{NeighbourAttribute, NeighbourMessage, NeighbourState},
        route::{RouteAttribute, RouteMessage, RouteMetric, RouteType},
    },
    sys::{AsyncSocket as _, SocketAddr},
};

use crate::config::{CLAT_GATEWAY, CLAT_IPV4, Clat, Config, Ipv6Net, Translation};

/// Bytes an IPv4 packet grows by when translated: the IPv6 header is 20
/// bytes longer, and a fragment also needs an 8-byte Fragment header.
const TRANSLATION_OVERHEAD: u32 = 20 + 8;
/// Metric of a CLAT's IPv4 default route: behind any the network provides.
const CLAT_ROUTE_METRIC: u32 = 2048;
/// Valid lifetime of a CLAT's IPv6 address, renewed at every maintenance
/// interval.
const CLAT_ADDRESS_LIFETIME_SECS: u32 = 300;
/// Link-layer address for the permanent neighbour entry of a CLAT's gateway.
const GATEWAY_LINK_ADDRESS: [u8; 6] = xlat464_common::maps::CLAT_GATEWAY_MAC;
const ETH_HLEN: u32 = xlat464_common::proto::ETH_HLEN as u32;
/// Largest packet IPv4 and IPv6 can express without jumbo payloads.
const MAX_IP_PACKET: u32 = 65_536;
/// Netlink attributes netlink-packet-route does not name.
const IFLA_GRO_MAX_SIZE: u16 = 58;
const IFLA_GRO_IPV4_MAX_SIZE: u16 = 64;

/// A network interface, as the kernel knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub index: u32,
    pub mtu: u32,
    /// 14 on Ethernet, 0 on layer-3 devices.
    pub link_header_len: u32,
    /// The interface's MAC address, on Ethernet.
    pub mac: Option<[u8; 6]>,
}

impl Interface {
    pub async fn get(handle: &Handle, name: &str) -> Result<Self> {
        let link = link_by_name(handle, name).await?;
        let mtu = link
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                LinkAttribute::Mtu(mtu) => Some(*mtu),
                _ => None,
            })
            .with_context(|| format!("interface {name} reports no MTU"))?;
        let (link_header_len, mac) = match link.header.link_layer_type {
            LinkLayerType::Ether => (ETH_HLEN, Some(mac_address(&link).context("Ethernet interface without address")?)),
            LinkLayerType::None | LinkLayerType::Rawip | LinkLayerType::Ppp => (0, None),
            other => bail!("interface {name} has unsupported link type {other:?}; Ethernet and layer-3 devices are"),
        };
        Ok(Self { name: name.to_owned(), index: link.header.index, mtu, link_header_len, mac })
    }

    pub fn is_ethernet(&self) -> bool {
        self.link_header_len == ETH_HLEN
    }
}

/// The LAN interfaces, in the order of [`Config::interfaces`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lan {
    interfaces: Vec<Interface>,
}

impl Lan {
    pub async fn get(handle: &Handle, names: &[String]) -> Result<Self> {
        let mut interfaces = Vec::with_capacity(names.len());
        for name in names {
            interfaces.push(Interface::get(handle, name).await?);
        }
        Self::new(interfaces)
    }

    pub(crate) fn new(interfaces: Vec<Interface>) -> Result<Self> {
        ensure!(!interfaces.is_empty(), "no LAN interface");
        for (position, interface) in interfaces.iter().enumerate() {
            // Two names of one device would give it two sets of translations.
            if let Some(same) = interfaces[..position].iter().find(|other| other.index == interface.index) {
                bail!("{} and {} are the same interface", same.name, interface.name);
            }
        }
        Ok(Self { interfaces })
    }

    pub fn interfaces(&self) -> &[Interface] {
        &self.interfaces
    }

    /// The interface a translation serves.
    pub fn of(&self, translation: &Translation) -> Result<&Interface> {
        self.interfaces.get(translation.interface).context("translation without interface")
    }

    /// The largest MTU: what the slow path's TAP device must carry.
    pub fn max_mtu(&self) -> u32 {
        self.interfaces.iter().map(|interface| interface.mtu).max().unwrap_or_default()
    }

    /// Whether these are the devices the data path was loaded for. The
    /// programs are bound to interface indices and link types, and the slow
    /// path to MAC addresses; only the MTU is followed while running.
    pub fn is_same_as(&self, loaded: &Lan) -> bool {
        let identity = |lan: &Lan| -> Vec<_> {
            lan.interfaces.iter().map(|interface| (interface.index, interface.link_header_len, interface.mac)).collect()
        };
        identity(self) == identity(loaded)
    }
}

/// Brings up the slow path's TAP device with the LAN MTU. It gets no IPv6
/// link-local address, so the kernel never sends anything through it.
pub async fn bring_up_tap(handle: &Handle, name: &str, mtu: u32) -> Result<Interface> {
    let index = link_by_name(handle, name).await?.header.index;
    let no_addresses =
        LinkAttribute::AfSpecUnspec(vec![AfSpecUnspec::Inet6(vec![AfSpecInet6::AddrGenMode(In6AddrGenMode::None)])]);
    let message = LinkUnspec::new_with_index(index).mtu(mtu).append_extra_attribute(no_addresses).build();
    handle.link().set(message).execute().await.with_context(|| format!("configuring {name}"))?;
    handle
        .link()
        .set(LinkUnspec::new_with_index(index).up().build())
        .execute()
        .await
        .with_context(|| format!("bringing up {name}"))?;
    Interface::get(handle, name).await
}

async fn link_by_name(handle: &Handle, name: &str) -> Result<LinkMessage> {
    handle
        .link()
        .get()
        .match_name(name.to_owned())
        .execute()
        .try_next()
        .await
        .with_context(|| format!("looking up interface {name}"))?
        .with_context(|| format!("interface {name} does not exist"))
}

fn mac_address(link: &LinkMessage) -> Option<[u8; 6]> {
    link.attributes.iter().find_map(|attribute| match attribute {
        LinkAttribute::Address(bytes) => bytes.as_slice().try_into().ok(),
        _ => None,
    })
}

/// GRO may build packets above 64 KiB ("BIG TCP"), which IPv6 marks as
/// jumbograms and IPv4 with a zero length. Neither can be translated: the
/// other protocol cannot express them. Refuse to run where that can happen.
pub async fn check_gro_limits(handle: &Handle, lan_names: &[String]) -> Result<()> {
    let mut links = handle.link().get().execute();
    while let Some(link) = links.try_next().await.context("listing interfaces")? {
        let name = link_name(&link);
        if let Some(size) = u32_attribute(&link, IFLA_GRO_IPV4_MAX_SIZE)
            && size > MAX_IP_PACKET
        {
            bail!("{name} aggregates IPv4 packets beyond 64 KiB; run `ip link set {name} gro_ipv4_max_size 65536`");
        }
        if lan_names.contains(&name)
            && let Some(size) = u32_attribute(&link, IFLA_GRO_MAX_SIZE)
        {
            ensure!(
                size <= MAX_IP_PACKET,
                "{name} aggregates IPv6 packets beyond 64 KiB; run `ip link set {name} gro_max_size 65536`"
            );
        }
    }
    Ok(())
}

fn link_name(link: &LinkMessage) -> String {
    link.attributes
        .iter()
        .find_map(|attribute| match attribute {
            LinkAttribute::IfName(name) => Some(name.clone()),
            _ => None,
        })
        .unwrap_or_else(|| format!("interface {}", link.header.index))
}

fn u32_attribute(link: &LinkMessage, kind: u16) -> Option<u32> {
    link.attributes.iter().find_map(|attribute| match attribute {
        LinkAttribute::Other(nla) if nla.kind() == kind && nla.value_len() == 4 => {
            let mut value = [0; 4];
            nla.emit_value(&mut value);
            Some(u32::from_ne_bytes(value))
        }
        _ => None,
    })
}

/// Something [`Routing`] installed.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Installed {
    Route(RouteMessage),
    Neighbour(NeighbourMessage),
}

impl Installed {
    /// Whether both are the same kernel object, whatever its other
    /// properties: a route to the same destination in the same table, or a
    /// neighbour entry for the same address on the same interface.
    fn is_same_object(&self, other: &Installed) -> bool {
        match (self, other) {
            (Installed::Route(a), Installed::Route(b)) => {
                a.header.address_family == b.header.address_family
                    && a.header.table == b.header.table
                    && a.header.destination_prefix_length == b.header.destination_prefix_length
                    && route_destination(a) == route_destination(b)
            }
            (Installed::Neighbour(a), Installed::Neighbour(b)) => {
                a.header.ifindex == b.header.ifindex
                    && a.header.family == b.header.family
                    && neighbour_destination(a) == neighbour_destination(b)
            }
            _ => false,
        }
    }
}

fn route_destination(route: &RouteMessage) -> Option<&RouteAttribute> {
    route.attributes.iter().find(|attribute| matches!(attribute, RouteAttribute::Destination(_)))
}

fn neighbour_destination(neighbour: &NeighbourMessage) -> Option<&NeighbourAttribute> {
    neighbour.attributes.iter().find(|attribute| matches!(attribute, NeighbourAttribute::Destination(_)))
}

/// A route or neighbour entry that was removed from the kernel, by anyone.
pub struct Removed(Installed);

impl Removed {
    /// Whether it was an IPv6 route.
    pub fn is_ipv6_route(&self) -> bool {
        matches!(&self.0, Installed::Route(route) if route.header.address_family == AddressFamily::Inet6)
    }
}

/// Something another program changed that the translator has to follow.
pub enum Change {
    /// A route or neighbour entry was removed, possibly one of ours.
    Removed(Removed),
    /// An address was added to or removed from some interface.
    Addresses,
    /// An interface was created, removed or changed.
    Links,
}

/// Notifications of [`Change`]s.
pub struct Changes {
    messages: UnboundedReceiver<(NetlinkMessage<RouteNetlinkMessage>, SocketAddr)>,
    /// Keeps the connection, and with it the notifications, alive.
    _handle: Handle,
}

impl Changes {
    /// Subscribes to the kernel's notifications, on a connection of its own.
    pub fn listen() -> Result<Self> {
        let (mut connection, handle, messages) =
            rtnetlink::new_connection().context("opening a netlink socket for notifications")?;
        let groups = RTMGRP_IPV4_ROUTE
            | RTMGRP_IPV6_ROUTE
            | RTMGRP_NEIGH
            | RTMGRP_IPV4_IFADDR
            | RTMGRP_IPV6_IFADDR
            | RTMGRP_LINK;
        connection
            .socket_mut()
            .socket_mut()
            .bind(&SocketAddr::new(0, groups))
            .context("subscribing to route, neighbour and address notifications")?;
        tokio::spawn(connection);
        Ok(Self { messages, _handle: handle })
    }

    /// Waits for the next change.
    pub async fn next(&mut self) -> Result<Change> {
        loop {
            let (message, _) = self.messages.next().await.context("the netlink notification socket closed")?;
            let NetlinkPayload::InnerMessage(message) = message.payload else { continue };
            match message {
                RouteNetlinkMessage::DelRoute(route) => return Ok(Change::Removed(Removed(Installed::Route(route)))),
                RouteNetlinkMessage::DelNeighbour(neighbour) => {
                    return Ok(Change::Removed(Removed(Installed::Neighbour(neighbour))));
                }
                RouteNetlinkMessage::NewAddress(_) | RouteNetlinkMessage::DelAddress(_) => {
                    return Ok(Change::Addresses);
                }
                RouteNetlinkMessage::NewLink(_) | RouteNetlinkMessage::DelLink(_) => return Ok(Change::Links),
                _ => {}
            }
        }
    }

    /// Forgets the notifications received so far.
    pub fn drain(&mut self) {
        while self.messages.try_recv().is_ok() {}
    }
}

/// What happened to a CLAT's uplink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkEvent {
    /// It can carry packets again.
    Up,
    /// It cannot carry packets: brought down, or without carrier.
    Down,
    /// It was removed, renamed or replaced by another device of its name.
    Gone,
}

/// The state of a CLAT's uplink, followed through the kernel's
/// notifications.
pub struct Uplink {
    name: String,
    index: u32,
    up: bool,
    handle: Handle,
    messages: UnboundedReceiver<(NetlinkMessage<RouteNetlinkMessage>, SocketAddr)>,
    /// Keeps the notifications alive.
    _notifications: Handle,
}

/// Whether a link can carry packets.
fn is_link_up(link: &LinkMessage) -> bool {
    link.header.flags.contains(LinkFlags::Up | LinkFlags::LowerUp)
}

impl Uplink {
    /// Starts following interface `name`; `None` if it does not exist.
    pub async fn watch(handle: &Handle, name: &str) -> Result<Option<Self>> {
        // Subscribed before the state is read, so that no change is missed.
        let (mut connection, notifications, messages) =
            rtnetlink::new_connection().context("opening a netlink socket for notifications")?;
        connection
            .socket_mut()
            .socket_mut()
            .bind(&SocketAddr::new(0, RTMGRP_LINK))
            .context("subscribing to link notifications")?;
        tokio::spawn(connection);
        let mut uplink = Self {
            name: name.to_owned(),
            index: 0,
            up: false,
            handle: handle.clone(),
            messages,
            _notifications: notifications,
        };
        let Some(link) = uplink.read().await? else { return Ok(None) };
        uplink.index = link.header.index;
        uplink.up = is_link_up(&link);
        Ok(Some(uplink))
    }

    async fn read(&self) -> Result<Option<LinkMessage>> {
        match self.handle.link().get().match_name(self.name.clone()).execute().try_next().await {
            Ok(link) => Ok(link),
            Err(rtnetlink::Error::NetlinkError(error)) if error.raw_code() == -libc::ENODEV => Ok(None),
            Err(error) => Err(error).with_context(|| format!("looking up interface {}", self.name)),
        }
    }

    pub fn is_up(&self) -> bool {
        self.up
    }

    /// Reads the state anew, without waiting for notifications. Returns
    /// whether the interface is still the same one.
    pub async fn refresh(&mut self) -> Result<bool> {
        while self.messages.try_recv().is_ok() {}
        match self.read().await? {
            Some(link) if link.header.index == self.index => {
                self.up = is_link_up(&link);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Waits for the next change of state.
    pub async fn next(&mut self) -> Result<LinkEvent> {
        loop {
            let (message, _) = self.messages.next().await.context("the netlink notification socket closed")?;
            let NetlinkPayload::InnerMessage(message) = message.payload else { continue };
            match message {
                RouteNetlinkMessage::DelLink(link) if link.header.index == self.index => return Ok(LinkEvent::Gone),
                RouteNetlinkMessage::NewLink(link) => {
                    let named = link_name(&link) == self.name;
                    if (link.header.index == self.index) != named {
                        return Ok(LinkEvent::Gone);
                    }
                    let up = is_link_up(&link);
                    if named && up != self.up {
                        self.up = up;
                        return Ok(if up { LinkEvent::Up } else { LinkEvent::Down });
                    }
                }
                _ => {}
            }
        }
    }
}

/// The interface identifiers of the CLAT addresses this daemon has used,
/// by on-link prefix. Back on a network, the CLAT has the address it had
/// there, so the NAT64 still knows it; on another network it has another,
/// so the host cannot be recognised by it. Kept in memory only.
#[derive(Default)]
pub struct ClatIdentifiers(Vec<(Ipv6Net, u64)>);

impl ClatIdentifiers {
    /// Networks remembered at most.
    const CAPACITY: usize = 8;

    fn of(&mut self, prefix: Ipv6Net) -> Result<u64> {
        if let Some(position) = self.0.iter().position(|(known, _)| *known == prefix) {
            // Most recently used last.
            let entry = self.0.remove(position);
            self.0.push(entry);
            return Ok(entry.1);
        }
        let identifier = random_interface_id()?;
        if self.0.len() == Self::CAPACITY {
            self.0.remove(0);
        }
        self.0.push((prefix, identifier));
        Ok(identifier)
    }
}

/// A global IPv6 address of an interface.
struct GlobalAddress {
    address: Ipv6Addr,
    prefix_len: u8,
    /// No longer to be used for new connections.
    deprecated: bool,
}

/// The global IPv6 addresses of an interface, link-local ones excluded.
async fn global_addresses(handle: &Handle, interface: &Interface) -> Result<Vec<GlobalAddress>> {
    let mut messages = handle.address().get().set_link_index_filter(interface.index).execute();
    let mut addresses = Vec::new();
    while let Some(message) =
        messages.try_next().await.with_context(|| format!("reading the addresses of {}", interface.name))?
    {
        let header = &message.header;
        // The kernel may ignore the filter.
        if header.index != interface.index
            || header.family != AddressFamily::Inet6
            || header.scope != AddressScope::Universe
        {
            continue;
        }
        let mut address = None;
        let mut deprecated = false;
        for attribute in &message.attributes {
            match attribute {
                AddressAttribute::Address(IpAddr::V6(value)) => address = Some(*value),
                AddressAttribute::Flags(flags) => deprecated = flags.contains(AddressFlags::Deprecated),
                _ => {}
            }
        }
        if let Some(address) = address {
            addresses.push(GlobalAddress { address, prefix_len: header.prefix_len, deprecated });
        }
    }
    Ok(addresses)
}

/// The on-link IPv6 prefixes of an interface: the networks of its global
/// addresses. Link-local addresses and host addresses (/128) have none.
pub async fn on_link_prefixes(handle: &Handle, interface: &Interface) -> Result<Vec<Ipv6Net>> {
    let mut prefixes = Vec::new();
    for address in global_addresses(handle, interface).await? {
        if !(1..128).contains(&address.prefix_len) {
            continue;
        }
        let prefix = Ipv6Net::containing(address.address, address.prefix_len);
        if !prefixes.contains(&prefix) {
            prefixes.push(prefix);
        }
    }
    Ok(prefixes)
}

/// Whether an address is a unique local one (`fc00::/7`).
fn is_unique_local(address: Ipv6Addr) -> bool {
    address.octets()[0] & 0xfe == 0xfc
}

/// The CLAT's addresses on the uplink (see the module documentation).
pub struct ClatAddresses {
    handle: Handle,
    uplink: Interface,
    ipv6: Ipv6Addr,
    /// The on-link prefix the IPv6 address was chosen in, if it was.
    prefix: Option<Ipv6Net>,
}

impl ClatAddresses {
    /// Chooses the IPv6 address, unless the configuration names one, and
    /// installs both addresses. `None` if the uplink has no prefix to
    /// choose the address in (yet).
    pub async fn install(
        handle: Handle,
        clat: &Clat,
        uplink: &Interface,
        identifiers: &mut ClatIdentifiers,
    ) -> Result<Option<Self>> {
        let nat64 = clat.nat64_prefix()?;
        let (ipv6, prefix) = match clat.address {
            Some(address) => {
                ensure!(!nat64.contains(address), "the configured CLAT address lies inside the NAT64 prefix");
                (address, None)
            }
            None => {
                let Some(prefix) = clat_prefix(&handle, uplink, &nat64).await? else { return Ok(None) };
                (address_in(&prefix, identifiers.of(prefix)?), Some(prefix))
            }
        };
        let addresses = Self { handle, uplink: uplink.clone(), ipv6, prefix };
        addresses.renew().await?;
        Ok(Some(addresses))
    }

    fn ipv4_request(&self) -> rtnetlink::AddressAddRequest {
        self.handle.address().add(self.uplink.index, IpAddr::V4(CLAT_IPV4), 32).replace()
    }

    async fn has_ipv4(&self) -> Result<bool> {
        let mut messages = self.handle.address().get().set_link_index_filter(self.uplink.index).execute();
        while let Some(message) = messages.try_next().await.context("reading the uplink's addresses")? {
            let is_ours = message.header.index == self.uplink.index
                && message.attributes.iter().any(|attribute| {
                    matches!(attribute, AddressAttribute::Address(IpAddr::V4(address)) if *address == CLAT_IPV4)
                });
            if is_ours {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn ipv6(&self) -> Ipv6Addr {
        self.ipv6
    }

    /// Adds the addresses, or extends the IPv6 address's lifetime.
    pub async fn renew(&self) -> Result<()> {
        self.ipv4_request().execute().await.context("adding the CLAT's IPv4 address")?;
        let mut request = self.handle.address().add(self.uplink.index, IpAddr::V6(self.ipv6), 128).replace();
        let mut lifetimes = CacheInfo::default();
        lifetimes.ifa_preferred = 0;
        lifetimes.ifa_valid = CLAT_ADDRESS_LIFETIME_SECS;
        request.message_mut().attributes.push(AddressAttribute::CacheInfo(lifetimes));
        request.execute().await.context("adding the CLAT's IPv6 address")
    }

    /// Puts the addresses back if another program removed one. Returns
    /// whether it had to.
    pub async fn restore(&self) -> Result<bool> {
        let present = self.has_ipv4().await?
            && global_addresses(&self.handle, &self.uplink).await?.iter().any(|address| address.address == self.ipv6);
        if !present {
            self.renew().await?;
        }
        Ok(!present)
    }

    /// Whether the prefix the address was chosen in is still on-link. An
    /// address from the configuration is the administrator's to keep valid.
    pub async fn is_on_link(&self) -> Result<bool> {
        let Some(prefix) = self.prefix else { return Ok(true) };
        Ok(on_link_prefixes(&self.handle, &self.uplink).await?.contains(&prefix))
    }

    /// Whether the kernel has an IPv6 route to the NAT64 prefix through
    /// the uplink: without one, it drops what the CLAT translates.
    pub async fn has_route(&self, nat64: &Ipv6Net) -> Result<bool> {
        // Any address of the prefix: the one of 192.0.0.170.
        let target = xlat464_common::addr::embed(&nat64.addr.octets(), nat64.len.into(), [192, 0, 0, 170]);
        let lookup = RouteMessageBuilder::<Ipv6Addr>::new()
            .destination_prefix(target.into(), 128)
            .output_interface(self.uplink.index)
            .build();
        match self.handle.route().get(lookup).execute().try_next().await {
            Ok(Some(route)) => Ok(route.header.kind == RouteType::Unicast),
            Ok(None) => Ok(false),
            // "Network is unreachable" and the like.
            Err(rtnetlink::Error::NetlinkError(_)) => Ok(false),
            Err(error) => Err(error).context("looking up the route to the NAT64 prefix"),
        }
    }

    /// Removes the addresses.
    pub async fn remove(self) {
        let message = self.ipv4_request().message_mut().clone();
        if let Err(error) = self.handle.address().del(message).execute().await {
            warn!("removing the CLAT's IPv4 address: {error}");
        }
        let mut request = self.handle.address().add(self.uplink.index, IpAddr::V6(self.ipv6), 128);
        let message = request.message_mut().clone();
        if let Err(error) = self.handle.address().del(message).execute().await {
            warn!("removing the CLAT's IPv6 address: {error}");
        }
    }
}

/// The on-link prefix a CLAT address is chosen in. Hosts choose their
/// source address by RFC 6724: towards a unique local NAT64 prefix a unique
/// local source, towards any other a global one. The CLAT address follows
/// the same rule, so that the NAT64 sees the source it expects. Prefixes of
/// deprecated addresses are being withdrawn and are not used.
async fn clat_prefix(handle: &Handle, uplink: &Interface, nat64: &Ipv6Net) -> Result<Option<Ipv6Net>> {
    let wants_unique_local = is_unique_local(nat64.addr);
    let candidates: Vec<_> = global_addresses(handle, uplink)
        .await?
        .into_iter()
        .filter(|address| !address.deprecated && (1..=64).contains(&address.prefix_len))
        .filter(|address| !nat64.contains(address.address))
        .collect();
    Ok(candidates
        .iter()
        .find(|address| is_unique_local(address.address) == wants_unique_local)
        .or(candidates.first())
        .map(|address| Ipv6Net::containing(address.address, address.prefix_len)))
}

/// The address with the given interface identifier in `prefix`.
fn address_in(prefix: &Ipv6Net, interface_id: u64) -> Ipv6Addr {
    (u128::from(prefix.addr) | u128::from(interface_id)).into()
}

/// A random, non-zero interface identifier: nothing about the host can be
/// read from a CLAT address.
fn random_interface_id() -> Result<u64> {
    let mut bytes = [0; 8];
    File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut bytes)).context("reading /dev/urandom")?;
    // Zero is the subnet-router anycast address.
    Ok(u64::from_be_bytes(bytes).max(1))
}

/// Installed routing state, removed by [`Routing::remove`].
pub struct Routing {
    handle: Handle,
    installed: Vec<Installed>,
    lan: Lan,
    /// Whether to install a CLAT's route instead of a NAT64's.
    clat: bool,
}

impl Routing {
    /// Installs the routing state, replacing leftovers of an earlier run.
    /// On failure, whatever was installed is removed again.
    pub async fn install(handle: Handle, config: &Config, lan: &Lan) -> Result<Self> {
        let mut routing = Self { handle, installed: Vec::new(), lan: lan.clone(), clat: config.clat.is_some() };
        if let Err(error) = routing.install_all(config).await {
            routing.remove().await;
            return Err(error);
        }
        for translation in &config.translations {
            let interface = lan.of(translation)?;
            info!(
                "{}: translating {} into {} (pool route MTU {})",
                interface.name,
                translation.prefix,
                translation.pool,
                pool_mtu(interface.mtu)?
            );
        }
        Ok(routing)
    }

    /// Whether `removed` is something this translator installed.
    pub fn owns(&self, removed: &Removed) -> bool {
        self.installed.iter().any(|installed| installed.is_same_object(&removed.0))
    }

    /// Installs everything again, after another program (typically a
    /// network manager reconfiguring the interface) removed some of it.
    /// Whatever is still there is replaced by itself.
    pub async fn restore(&mut self, config: &Config) -> Result<()> {
        self.install_all(config).await
    }

    async fn install_all(&mut self, config: &Config) -> Result<()> {
        if self.clat {
            return self.add_clat().await;
        }
        for (index, translation) in config.translations.iter().enumerate() {
            // Several interfaces may serve the same prefix.
            let prefix_is_new = config.translations[..index].iter().all(|earlier| earlier.prefix != translation.prefix);
            self.add_domain(translation, prefix_is_new).await?;
        }
        Ok(())
    }

    /// A CLAT's IPv4 default route through the uplink.
    async fn add_clat(&mut self) -> Result<()> {
        let uplink = self.lan.interfaces().first().context("no uplink")?.clone();
        if uplink.is_ethernet() {
            let mut request = self
                .handle
                .neighbours()
                .add(uplink.index, IpAddr::V4(CLAT_GATEWAY))
                .link_local_address(&GATEWAY_LINK_ADDRESS)
                .state(NeighbourState::Permanent)
                .replace();
            let neighbour = request.message_mut().clone();
            request.execute().await.context("adding the gateway neighbour entry")?;
            self.record(Installed::Neighbour(neighbour));
        }
        let route = clat_route(&uplink)?;
        self.handle.route().add(route.clone()).replace().execute().await.context("adding the CLAT's default route")?;
        self.record(Installed::Route(route));
        Ok(())
    }

    async fn add_domain(&mut self, translation: &Translation, prefix_is_new: bool) -> Result<()> {
        let interface = self.lan.of(translation)?.clone();
        // The rejecting route goes first: the kernel validates the onlink
        // gateway below against the routes covering it.
        if prefix_is_new {
            let unreachable = RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(translation.prefix.addr, translation.prefix.len)
                .kind(RouteType::Unreachable)
                .build();
            self.handle
                .route()
                .add(unreachable.clone())
                .replace()
                .execute()
                .await
                .context("adding the prefix route")?;
            self.record(Installed::Route(unreachable));
        }

        if interface.is_ethernet() {
            let mut request = self
                .handle
                .neighbours()
                .add(interface.index, IpAddr::V6(gateway(translation)))
                .link_local_address(&GATEWAY_LINK_ADDRESS)
                .state(NeighbourState::Permanent)
                .replace();
            let neighbour = request.message_mut().clone();
            request.execute().await.context("adding the gateway neighbour entry")?;
            self.record(Installed::Neighbour(neighbour));
        }

        let route = pool_route(translation, &interface)?;
        self.handle.route().add(route.clone()).replace().execute().await.context("adding the pool route")?;
        self.record(Installed::Route(route));
        Ok(())
    }

    /// Remembers what was installed, in its current form, for
    /// [`Routing::remove`].
    fn record(&mut self, new: Installed) {
        match self.installed.iter_mut().find(|installed| installed.is_same_object(&new)) {
            Some(installed) => *installed = new,
            None => self.installed.push(new),
        }
    }

    /// Follows MTU changes of the LAN interfaces by updating the routes of
    /// their pools.
    pub async fn update_mtu(&mut self, config: &Config, lan: &Lan) -> Result<()> {
        if self.clat {
            let (old, new) = (self.lan.interfaces().first(), lan.interfaces().first());
            let changed = old.map(|interface| interface.mtu) != new.map(|interface| interface.mtu);
            self.lan = lan.clone();
            if changed {
                info!("the uplink's MTU changed; updating the CLAT's default route");
                self.add_clat().await?;
            }
            return Ok(());
        }
        for translation in &config.translations {
            let (old, new) = (self.lan.of(translation)?, lan.of(translation)?);
            if old.mtu == new.mtu {
                continue;
            }
            info!(
                "{}: MTU changed from {} to {}; updating the route of {}",
                new.name, old.mtu, new.mtu, translation.pool
            );
            let route = pool_route(translation, new)?;
            self.handle.route().add(route.clone()).replace().execute().await.context("updating the pool route")?;
            self.record(Installed::Route(route));
        }
        self.lan = lan.clone();
        Ok(())
    }

    /// Removes the routing state, in reverse order. Failures are logged:
    /// removal continues so as to leave as little behind as possible.
    pub async fn remove(self) {
        for installed in self.installed.into_iter().rev() {
            let result = match installed {
                Installed::Route(route) => self.handle.route().del(route).execute().await,
                Installed::Neighbour(neighbour) => self.handle.neighbours().del(neighbour).execute().await,
            };
            if let Err(error) = result {
                warn!("removing routing state: {error}");
            }
        }
    }
}

/// The route that sends a pool to the egress program of its interface.
fn pool_route(translation: &Translation, interface: &Interface) -> Result<RouteMessage> {
    let builder = RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(translation.pool.addr, translation.pool.len)
        .output_interface(interface.index);
    let mut route =
        if interface.is_ethernet() { builder.via(gateway(translation)).onlink().build() } else { builder.build() };
    route.attributes.push(RouteAttribute::Metrics(vec![RouteMetric::Mtu(pool_mtu(interface.mtu)?)]));
    Ok(route)
}

/// A CLAT's IPv4 default route: through the uplink, where the egress
/// program translates, from the CLAT's IPv4 address.
fn clat_route(uplink: &Interface) -> Result<RouteMessage> {
    let builder = RouteMessageBuilder::<Ipv4Addr>::new()
        .output_interface(uplink.index)
        .pref_source(CLAT_IPV4)
        .priority(CLAT_ROUTE_METRIC);
    let mut route = if uplink.is_ethernet() { builder.gateway(CLAT_GATEWAY).onlink().build() } else { builder.build() };
    route.attributes.push(RouteAttribute::Metrics(vec![RouteMetric::Mtu(pool_mtu(uplink.mtu)?)]));
    Ok(route)
}

/// The IPv6 next hop of a pool route on Ethernet: the first address of the
/// prefix.
fn gateway(translation: &Translation) -> Ipv6Addr {
    translation.prefix.addr
}

/// MTU of a pool route: translated packets must fit the MTU of its interface.
fn pool_mtu(lan_mtu: u32) -> Result<u32> {
    const MIN_LAN_MTU: u32 = xlat464_common::proto::IPV6_MIN_MTU as u32;
    if lan_mtu < MIN_LAN_MTU {
        bail!("the LAN MTU {lan_mtu} is below the IPv6 minimum of {MIN_LAN_MTU}");
    }
    Ok(lan_mtu - TRANSLATION_OVERHEAD)
}

#[cfg(test)]
mod tests {
    use rtnetlink::{
        packet_core::DefaultNla,
        packet_route::route::{RouteAddress, RouteFlags, RouteVia},
    };

    use super::*;

    #[test]
    fn clat_identifiers_are_kept_per_network() {
        let prefix = |index: u16| Ipv6Net::containing(Ipv6Addr::new(0x2001, 0xdb8, index, 0, 0, 0, 0, 0), 64);
        let mut identifiers = ClatIdentifiers::default();
        let home = identifiers.of(prefix(1)).unwrap();
        assert_ne!(home, 0);
        assert_ne!(identifiers.of(prefix(2)).unwrap(), home, "another network, another identifier");
        assert_eq!(identifiers.of(prefix(1)).unwrap(), home, "the same network, the same identifier");
        // Bounded: the network not seen for the longest is forgotten.
        for index in 3..3 + ClatIdentifiers::CAPACITY as u16 - 1 {
            identifiers.of(prefix(index)).unwrap();
        }
        assert_eq!(identifiers.0.len(), ClatIdentifiers::CAPACITY);
        assert_eq!(identifiers.of(prefix(1)).unwrap(), home);
        assert!(!identifiers.0.iter().any(|(known, _)| *known == prefix(2)));
    }

    #[test]
    fn pool_mtu_leaves_room_for_translation() {
        assert_eq!(pool_mtu(1500).unwrap(), 1472);
        assert_eq!(pool_mtu(1280).unwrap(), 1252);
        assert!(pool_mtu(1279).is_err());
    }

    fn interface(name: &str, index: u32, mtu: u32, ethernet: bool) -> Interface {
        Interface {
            name: name.to_owned(),
            index,
            mtu,
            link_header_len: if ethernet { ETH_HLEN } else { 0 },
            mac: ethernet.then_some([2, 0, 0, 0, 0, index as u8]),
        }
    }

    #[test]
    fn lan_rejects_unusable_combinations() {
        assert!(Lan::new(vec![]).is_err());
        assert!(Lan::new(vec![interface("lan0", 2, 1500, true), interface("alias0", 2, 1500, true)]).is_err());
        // Any mix of link types, in any order.
        let lan = Lan::new(vec![interface("wg0", 5, 1420, false), interface("lan0", 2, 1500, true)]).unwrap();
        assert_eq!(lan.max_mtu(), 1500);
    }

    #[test]
    fn lan_identity_ignores_the_mtu_only() {
        let loaded = Lan::new(vec![interface("lan0", 2, 1500, true), interface("wg0", 5, 1420, false)]).unwrap();
        let resized = Lan::new(vec![interface("lan0", 2, 9000, true), interface("wg0", 5, 1420, false)]).unwrap();
        let recreated = Lan::new(vec![interface("lan0", 2, 1500, true), interface("wg0", 9, 1420, false)]).unwrap();
        assert!(resized.is_same_as(&loaded));
        assert!(!recreated.is_same_as(&loaded));
    }

    const TWO_DOMAINS: &str = r#"
        interface = "lan0"
        allowed_sources = ["2001:db8:1::/48"]

        [[translation]]
        interface = "lan0"
        prefix = "64:ff9b::/96"
        pool = "10.64.0.0/24"

        [[translation]]
        interface = "wg0"
        prefix = "2001:db8:64::/96"
        pool = "10.65.0.0/23"
    "#;

    fn metrics(route: &RouteMessage) -> Vec<RouteMetric> {
        route
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                RouteAttribute::Metrics(metrics) => Some(metrics.clone()),
                _ => None,
            })
            .expect("a route with metrics")
    }

    /// A pool is routed to the interface of its domain: through the
    /// prefix's first address where a next hop is needed to resolve, and
    /// with an MTU that leaves room for translation. The MTU is not
    /// locked: a network manager must be able to remove the route.
    #[test]
    fn a_pool_is_routed_to_its_interface() {
        let config: Config = TWO_DOMAINS.parse().unwrap();
        let lan = Lan::new(vec![interface("lan0", 2, 1500, true), interface("wg0", 5, 1420, false)]).unwrap();
        let (ethernet, tunnel) = (&config.translations[0], &config.translations[1]);
        assert_eq!(lan.of(ethernet).unwrap().name, "lan0");
        assert_eq!(lan.of(tunnel).unwrap().name, "wg0");

        let route = pool_route(ethernet, lan.of(ethernet).unwrap()).unwrap();
        assert_eq!((route.header.address_family, route.header.destination_prefix_length), (AddressFamily::Inet, 24));
        let destination = RouteAttribute::Destination(RouteAddress::Inet(Ipv4Addr::new(10, 64, 0, 0)));
        assert!(route.attributes.contains(&destination));
        assert!(route.attributes.contains(&RouteAttribute::Oif(2)));
        let next_hop = RouteAttribute::Via(RouteVia::Inet6("64:ff9b::".parse().unwrap()));
        assert!(route.attributes.contains(&next_hop), "{:?}", route.attributes);
        assert!(route.header.flags.contains(RouteFlags::Onlink));
        assert_eq!(metrics(&route), [RouteMetric::Mtu(1472)]);

        let route = pool_route(tunnel, lan.of(tunnel).unwrap()).unwrap();
        assert_eq!(route.header.destination_prefix_length, 23);
        assert!(route.attributes.contains(&RouteAttribute::Oif(5)));
        assert!(!route.attributes.iter().any(|attribute| matches!(attribute, RouteAttribute::Via(_))));
        assert!(!route.header.flags.contains(RouteFlags::Onlink));
        assert_eq!(metrics(&route), [RouteMetric::Mtu(1392)]);

        assert!(pool_route(tunnel, &interface("ppp0", 6, 1000, false)).is_err(), "below the IPv6 minimum");
        // More translations than interfaces is a configuration the loader
        // never passes on.
        let alone = Lan::new(vec![interface("lan0", 2, 1500, true)]).unwrap();
        assert!(alone.of(tunnel).is_err());
    }

    /// A CLAT's default route yields to any the network provides, and
    /// names the source that the egress program translates.
    #[test]
    fn a_clat_routes_ipv4_through_the_uplink() {
        let route = clat_route(&interface("wlan0", 3, 1500, true)).unwrap();
        assert_eq!((route.header.address_family, route.header.destination_prefix_length), (AddressFamily::Inet, 0));
        assert!(route.attributes.contains(&RouteAttribute::Oif(3)));
        assert!(route.attributes.contains(&RouteAttribute::Priority(CLAT_ROUTE_METRIC)));
        assert!(route.attributes.contains(&RouteAttribute::PrefSource(RouteAddress::Inet(CLAT_IPV4))));
        assert!(route.attributes.contains(&RouteAttribute::Gateway(RouteAddress::Inet(CLAT_GATEWAY))));
        assert!(route.header.flags.contains(RouteFlags::Onlink));
        assert_eq!(metrics(&route), [RouteMetric::Mtu(1472)]);

        // A layer-3 uplink (mobile broadband) resolves no next hop.
        let route = clat_route(&interface("wwan0", 4, 1430, false)).unwrap();
        assert!(!route.attributes.iter().any(|attribute| matches!(attribute, RouteAttribute::Gateway(_))));
        assert_eq!(metrics(&route), [RouteMetric::Mtu(1402)]);
        assert!(clat_route(&interface("wwan0", 4, 1200, false)).is_err());
    }

    /// What was removed is recognised as ours by what it is, not by
    /// properties another program may have changed.
    #[test]
    fn an_installed_object_is_recognised_whatever_its_properties() {
        let config: Config = TWO_DOMAINS.parse().unwrap();
        let (first, second) = (&config.translations[0], &config.translations[1]);
        let route =
            |translation, mtu| Installed::Route(pool_route(translation, &interface("lan0", 2, mtu, true)).unwrap());
        assert!(route(first, 1500).is_same_object(&route(first, 9000)), "another MTU, the same route");
        assert!(!route(first, 1500).is_same_object(&route(second, 1500)), "another destination");
        let mut other_table = pool_route(first, &interface("lan0", 2, 1500, true)).unwrap();
        other_table.header.table = 100;
        assert!(!route(first, 1500).is_same_object(&Installed::Route(other_table)));
        let mut other_length = pool_route(first, &interface("lan0", 2, 1500, true)).unwrap();
        other_length.header.destination_prefix_length = 25;
        assert!(!route(first, 1500).is_same_object(&Installed::Route(other_length)));

        let neighbour = |ifindex, address: Ipv4Addr| {
            let mut message = NeighbourMessage::default();
            message.header.ifindex = ifindex;
            message.header.family = AddressFamily::Inet;
            message.header.state = NeighbourState::Permanent;
            message.attributes.push(NeighbourAttribute::Destination(address.into()));
            message
        };
        let gateway = Installed::Neighbour(neighbour(3, CLAT_GATEWAY));
        let mut stale = neighbour(3, CLAT_GATEWAY);
        stale.header.state = NeighbourState::Stale;
        assert!(gateway.is_same_object(&Installed::Neighbour(stale)));
        assert!(!gateway.is_same_object(&Installed::Neighbour(neighbour(4, CLAT_GATEWAY))));
        assert!(!gateway.is_same_object(&Installed::Neighbour(neighbour(3, CLAT_IPV4))));
        assert!(!gateway.is_same_object(&route(first, 1500)) && !route(first, 1500).is_same_object(&gateway));

        // A removed IPv6 route may be the one to the NAT64 prefix.
        assert!(!Removed(route(first, 1500)).is_ipv6_route());
        assert!(!Removed(gateway).is_ipv6_route());
        let mut ipv6 = RouteMessage::default();
        ipv6.header.address_family = AddressFamily::Inet6;
        assert!(Removed(Installed::Route(ipv6)).is_ipv6_route());
    }

    #[test]
    fn reads_what_a_link_message_says() {
        let mut link = LinkMessage::default();
        link.header.index = 7;
        assert_eq!(link_name(&link), "interface 7");
        assert_eq!(mac_address(&link), None);
        assert_eq!(u32_attribute(&link, IFLA_GRO_MAX_SIZE), None);
        assert!(!is_link_up(&link));

        link.attributes.push(LinkAttribute::IfName("lan0".to_owned()));
        link.attributes.push(LinkAttribute::Address(vec![2, 0, 0, 0, 0, 1]));
        link.attributes
            .push(LinkAttribute::Other(DefaultNla::new(IFLA_GRO_MAX_SIZE, 65_536u32.to_ne_bytes().to_vec())));
        // An attribute of another size is not the number it is taken for.
        link.attributes.push(LinkAttribute::Other(DefaultNla::new(IFLA_GRO_IPV4_MAX_SIZE, vec![0; 8])));
        assert_eq!(link_name(&link), "lan0");
        assert_eq!(mac_address(&link), Some([2, 0, 0, 0, 0, 1]));
        assert_eq!(u32_attribute(&link, IFLA_GRO_MAX_SIZE), Some(65_536));
        assert_eq!(u32_attribute(&link, IFLA_GRO_IPV4_MAX_SIZE), None);

        // An address that is not an Ethernet one (InfiniBand has 20 bytes).
        let mut other = LinkMessage::default();
        other.attributes.push(LinkAttribute::Address(vec![0; 20]));
        assert_eq!(mac_address(&other), None);

        // Administratively up is not enough: the carrier must be there.
        link.header.flags = LinkFlags::Up;
        assert!(!is_link_up(&link));
        link.header.flags = LinkFlags::Up | LinkFlags::LowerUp;
        assert!(is_link_up(&link));
    }

    #[test]
    fn a_clat_address_is_its_identifier_in_the_prefix() {
        let prefix = Ipv6Net::containing("2001:db8:1:2::".parse().unwrap(), 64);
        assert_eq!(
            address_in(&prefix, 0x0123_4567_89ab_cdef),
            "2001:db8:1:2:123:4567:89ab:cdef".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(address_in(&prefix, 1), "2001:db8:1:2::1".parse::<Ipv6Addr>().unwrap());
        for _ in 0..16 {
            assert_ne!(random_interface_id().unwrap(), 0, "zero is the subnet-router anycast address");
        }
        assert!(is_unique_local("fd00:db8::1".parse().unwrap()) && is_unique_local("fc00::1".parse().unwrap()));
        assert!(!is_unique_local("2001:db8::1".parse().unwrap()) && !is_unique_local("fe80::1".parse().unwrap()));
    }

    #[test]
    fn an_interface_is_ethernet_by_its_link_header() {
        assert!(interface("lan0", 2, 1500, true).is_ethernet());
        assert!(!interface("wg0", 5, 1420, false).is_ethernet());
        let lan = Lan::new(vec![interface("lan0", 2, 1500, true)]).unwrap();
        assert_eq!(lan.interfaces(), [interface("lan0", 2, 1500, true)]);
    }
}
