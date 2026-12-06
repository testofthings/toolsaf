"""Model builder backend"""

import argparse
import ipaddress
import logging
import sys
import inspect
import json
from pathlib import Path

from typing import Any, Callable, Dict, List, Optional, Self, Tuple, Union, cast, Set

from toolsaf.core.address_ranges import NULL_PORT_RANGE, MulticastTarget, PortRange
from toolsaf.common.address import (AddressAtNetwork, Addresses, AnyAddress, DNSName, EndpointAddress, EntityTag,
                                  HWAddress, HWAddresses, IPAddress, IPAddresses, Network, Protocol, PseudoAddress)
from toolsaf.common.traffic import EvidenceSource
from toolsaf.common.basics import ConnectionType, ExternalActivity, HostType, Status
from toolsaf.adapters.batch_import import BatchImporter, LabelFilter
from toolsaf.core.components import CookieData, Cookies, DataReference, StoredData, OperatingSystem, Software
from toolsaf.common.property import PropertyVerdictValue
from toolsaf.core.event_logger import EventLogger
from toolsaf.core.serializer.event_serializer import EventSerializer
from toolsaf.core.serializer.model_serializer import SystemSerializer
from toolsaf.core.serializer.types import validate_upload_tag
from toolsaf.main import (ARP, DHCP, DNS, EAPOL, ICMP, NTP, SSH, HTTP, TCP, UDP, IP, TLS, MQTT, FTP,
                        BLEAdvertisement, ConnectionBuilder,
                        CookieBuilder, HostBuilder, MulticastConfigurer, NetworkBuilder, NodeBuilder,
                        ConfigurationException, OSBuilder, Proprietary, ProtocolConfigurer, ProtocolType,
                        SensitiveDataBuilder, ServiceBuilder, ServiceGroupBuilder, ServiceOrGroup,
                        SoftwareBuilder, SystemBuilder, IgnoreRulesBuilder)
from toolsaf.core.entity_removal import EntityRemoval
from toolsaf.core.model import Addressable, Connection, Host, IoTSystem, NetworkNode, SensitiveData, Service
from toolsaf.common.property import Properties, PropertyKey
from toolsaf.core.inspector import Inspector
from toolsaf.core.result import Report
from toolsaf.core.components import SoftwareComponent
from toolsaf.core.services import DHCPService, DNSService
from toolsaf.core.online_resources import OnlineResource
from toolsaf.common.entity import Entity
from toolsaf.common.verdict import Verdict
from toolsaf.common.android import MobilePermissions
from toolsaf.adapters.spdx_reader import SPDXJson
from toolsaf.diagram_visualizer import DiagramVisualizer
from toolsaf.core.ignore_rules import IgnoreRules
from toolsaf.core.uploader import Uploader

Backend = Union[
    'SystemBackend', 'NodeBackend', 'ConnectionBackend', 'ServiceBackend',
    'SoftwareBackend', 'NetworkBackend', 'CookieBackend'
]

# The loopback network is well-known, name and IP masks always imply each other
LOOPBACK_NETWORK_NAME = "loopback"
LOOPBACK_IP_MASK = ipaddress.ip_network("127.0.0.0/8")
LOOPBACK_IP_MASK_V6 = ipaddress.ip_network("::1/128")
LOOPBACK_IP_MASKS = {LOOPBACK_IP_MASK, LOOPBACK_IP_MASK_V6}


def parse_ip_mask(mask: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Parse the IP mask of a network. Can raise ConfigurationException"""
    try:
        return ipaddress.ip_network(mask.strip())
    except ValueError as e:
        raise ConfigurationException(f"Bad network IP mask '{mask}'") from e


class SystemBackend(SystemBuilder):
    """System model builder"""

    def __init__(self, name: str="Unnamed system") -> None:
        self.system = IoTSystem(name)
        self.hosts_by_name: Dict[str, 'HostBackend'] = {}
        self.entity_by_address: Dict[AddressAtNetwork, 'NodeBackend'] = {}
        self.backends_by_entity: Dict[Entity, Backend] = {}
        self.diagram = DiagramVisualizer(self)
        self.protocols: Dict[Any, 'ProtocolBackend'] = {}
        self.ignore_backend = IgnoreRulesBackend()
        self._changes: Dict[Entity | Network, bool] = {}  # changed entities, True if removed

    @classmethod
    def from_entity(cls, system: IoTSystem) -> 'SystemBackend':
        """Create a system backend for a deserialized system"""
        sb = cls()
        sb.system = system
        sb.backends_by_entity[system] = sb
        sb.ignore_backend.ignore_rules = system.ignore_rules
        sb._reconstruct_from_system()
        return sb

    def network(self, subnet: str="", ip_mask: Optional[str] = None) -> 'NetworkBuilder':
        if ip_mask and parse_ip_mask(ip_mask).is_loopback:
            subnet = subnet or LOOPBACK_NETWORK_NAME
        nb = NetworkBackend(self, subnet) if subnet else NetworkBackend(self)
        if not ip_mask and nb.network.name == LOOPBACK_NETWORK_NAME:
            ip_mask = str(LOOPBACK_IP_MASK)
        if ip_mask:
            nb.mask(ip_mask)
        self.changed(nb.network)
        return nb

    def device(self, name: str="") -> 'HostBackend':
        name = name or self._free_host_name("Device")
        b = self.get_host_(name, "Internet Of Things device")
        b.entity.host_type = HostType.DEVICE
        # E.g. ICMP ping is fine, but no reply unless in the model
        b.entity.external_activity = ExternalActivity.PASSIVE
        return b

    def backend(self, name: str="") -> 'HostBackend':
        name = name or self._free_host_name("Backend")
        b = self.get_host_(name, "Backend service over Internet")
        b.entity.host_type = HostType.REMOTE
        b.entity.external_activity = ExternalActivity.OPEN
        return b

    def mobile(self, name: str="") -> 'HostBackend':
        name = name or self._free_host_name("Mobile")
        b = self.get_host_(name, "Mobile application")
        b.entity.host_type = HostType.MOBILE
        # who know what apps etc.
        b.entity.external_activity = ExternalActivity.UNLIMITED
        return b

    def browser(self, name: str="") -> 'HostBackend':
        name = name or self._free_host_name("Browser")
        b = self.get_host_(name, "Browser")
        b.entity.host_type = HostType.BROWSER
        return b

    def any(self, name: str="", node_type: Optional[HostType] = None) -> 'HostBackend':
        name = name or self._free_host_name("Environment")
        b = self.get_host_(name, "Environment")
        b.entity.any_host = True
        b.entity.host_type = HostType.ADMINISTRATIVE if node_type is None else node_type
        # might serve other network nodes
        b.entity.external_activity = ExternalActivity.UNLIMITED
        return b

    def infra(self, name: str="") -> 'HostBackend':
        name = name or self._free_host_name("Infra")
        b = self.get_host_(name, "Part of the testing infrastructure")
        b.entity.host_type = HostType.ADMINISTRATIVE
        b.entity.external_activity = ExternalActivity.UNLIMITED
        b.entity.match_priority = 5
        return b

    def data(self, names: List[str], personal: bool=False, password: bool=False) -> 'SensitiveDataBackend':
        d = [SensitiveData(n, personal=personal, password=password)
             for n in names]
        return SensitiveDataBackend(self, d)

    def online_resource(self, name: str, url: str, keywords: List[str]) -> Self:
        if len(keywords) == 0:
            raise ConfigurationException("You must provide at least 1 keyword")
        self.system.online_resources.append(
            OnlineResource(name, url, keywords)
        )
        self.changed(self.system)
        return self

    def diagram_visualizer(self) -> 'DiagramVisualizer':
        return self.diagram

    def ignore(self, file_type: str) -> 'IgnoreRulesBackend':
        self.ignore_backend.new_rule(file_type)
        self.system.ignore_rules = self.ignore_backend.get_rules()
        self.changed(self.system)
        return self.ignore_backend

    def tag(self, tag: str) -> None:
        """
        Set a unique tag for the security statement. Must be between 3 and 50 characters long.
        Can only contain alphanumeric characters, - and ~
        """
        self.system.upload_tag = validate_upload_tag(tag)
        self.changed(self.system)

    # Backend methods

    def get_host_(self, name: str, description: str) -> 'HostBackend':
        """Get or create a host"""
        hb = self.hosts_by_name.get(name)
        if hb is None:
            tag = EntityTag.new(name)
            for other in self.system.get_hosts():
                if tag in other.addresses:
                    raise ConfigurationException(
                        f"Host name '{name}' conflicts with system address '{tag}' of host '{other.name}'")
            h = Host(self.system, name, tag=tag)  # tag is not renamed, name can be
            h.description = description
            h.match_priority = 10
            hb = HostBackend.new(h, self)
        self.changed(hb.entity)
        return hb

    def get_protocol_backend(self,
                             protocol: 'ProtocolConfigurer' | ProtocolType) -> 'ProtocolBackend':
        """Get protocol backend, create if required"""
        be = self.protocols.get(protocol)
        if be is None:
            if isinstance(protocol, ProtocolConfigurer):
                p = protocol
            else:
                # NOTE: All constructors are assumed to with parameterless
                p = protocol()  # type: ignore [call-arg]
            assert isinstance(
                p, ProtocolConfigurer), f"Not protocol type: {p.__class__.__name__}"
            be = self.protocols[p] = ProtocolBackend.new(p)
        return be

    def _free_host_name(self, name_base: str) -> str:
        renamed = self.system.get_entity(name_base)  # if exists, renamed to '<name_base> 1'
        n = self.system.free_child_name(name_base)
        if renamed:
            self.renamed_(renamed)
            # dirty hack, check all names match keys
            self.hosts_by_name = {
                h.entity.name: h for h in self.hosts_by_name.values()}
        return n

    def _check_unique_under_parent(self, host: Host) -> None:
        """Check that all children of the host have unique names"""
        child_names: Set[str] = set()
        for child in host.children:
            if child.name in child_names:
                raise ConfigurationException(f"Name {child.name} used more than once for {host.name}")
            child_names.add(child.name)

    def finish_(self) -> None:
        """Finish the model"""
        host_names: Set[str] = set()
        hosts = self.system.get_hosts()
        # each real host must have software and names under parents are unique
        for h in hosts:
            if not h.any_host and h.host_type != HostType.BROWSER:
                Software.ensure_default_software(h)
            if h.name in host_names:
                raise ConfigurationException(f"Name {h.name} used more than once")
            host_names.add(h.name)
            self._check_unique_under_parent(h)

    def get_backend(self, system_address: str) -> Optional[Backend]:
        """Get entity backend by system address"""
        for entity, backend in self.backends_by_entity.items():
            if entity.get_system_address().get_parseable_value() == system_address:
                return backend
        return None

    def changed(self, entity: Entity | Network) -> None:
        """Add entity to changed set"""
        self._changes[entity] = False

    def renamed_(self, entity: NetworkNode) -> None:
        """Add renamed entity to changed set, and entities which long name includes the name"""
        nodes = [entity, *entity.children]  # long name of service includes the parent name
        for e in nodes:
            self.changed(e)
        for c in self.system.get_connections(relevant_only=False):
            if c.source in nodes or c.target in nodes:  # long name includes names of the ends
                self.changed(c)

    def self_changed(self) -> None:
        """
        Add the system itself, and its default network, to changed set.
        Use when initially creating the system
        """
        self.changed(self.system.networks[0])
        self.changed(self.system)

    def serialize_statement_changes(self) -> List[Dict[str, Any]]:
        """Serialize changes done to the statement then reset change tracker.
        Removals are first, the dependent entities before the ones they depend on.
        Then changes, the parents before the children."""
        def order(change: Tuple[Entity | Network, bool]) -> Tuple[int, int, int, str]:
            rank, depth, address = SystemSerializer.order_key(change[0])
            return (0, -rank, -depth, address) if change[1] else (1, rank, depth, address)

        serializer = SystemSerializer()
        result: List[Dict[str, Any]] = []
        for entity, removed in sorted(self._changes.items(), key=order):
            if removed:
                if type(entity) in serializer.serializer_map:
                    result.append({"address": SystemSerializer.order_key(entity)[2], "type": "removed"})
            elif (serialized := serializer.serialize_object(entity)) is not None:
                result.append(serialized)
        self._changes = {}
        return result

    def remove_entity(self, entity: Entity) -> None:
        removal = EntityRemoval(self.system)
        removal.remove_entity(entity)
        removed = set(removal.entities)
        self.hosts_by_name = {n: b for n, b in self.hosts_by_name.items() if b.entity not in removed}
        self.entity_by_address = {a: b for a, b in self.entity_by_address.items() if b.entity not in removed}
        for backend in self.backends_by_entity.values():
            if isinstance(backend, HostBackend):
                backend.service_builders = {
                    k: b for k, b in backend.service_builders.items() if b.entity not in removed}
            if isinstance(backend, NodeBackend):
                backend.sw = {k: b for k, b in backend.sw.items() if b.sw not in removed}
        for e in removal.entities:
            self._changes[e] = True
            self.backends_by_entity.pop(e, None)
        if removal.ignore_rules_changed:
            self.changed(self.system)

    def remove_network(self, network: Network) -> None:
        EntityRemoval(self.system).remove_network(network)
        self._changes[network] = True

    @staticmethod
    def read_serialized_statement(file_path: Path) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """
        Read serialized statement from given file path and return entities and events separately
        """
        serialized_statement = json.loads(file_path.read_text(encoding='utf-8'))
        serializer_version = next(iter(serialized_statement))
        records = serialized_statement[serializer_version]

        split_index = next(
            (idx for idx, entry in enumerate(records) if entry.get("type") == "source"),
            len(records)
        )
        system_data = records[:split_index]
        source_data = records[split_index:]
        return system_data, source_data

    def _reconstruct_from_system(self) -> None:
        """Reconstruct backends from IoTSystem entities and populate bookkeeping"""
        for h in self.system.get_hosts():
            hb = HostBackend.from_entity(h, self)
            hb.register_existing_addresses()
            self._link_services_to_hosts(hb, h)
            self._build_component_backends(hb)

        for c in self.system.get_connections(relevant_only=False):
            ends = cast(
                Tuple[NodeBackend, ServiceBackend],
                (self.backends_by_entity[c.source], self.backends_by_entity[c.target])
            )
            self.backends_by_entity[c] = ConnectionBackend(c, ends)

    def _link_services_to_hosts(self, hb: 'HostBackend', parent_entity: Addressable) -> None:
        """Link ServiceBackends to HostBackends via service_builders"""
        for child in parent_entity.children:
            if not isinstance(child, Service):
                continue
            sb = ServiceBackend.from_entity(hb, child)
            key = ProtocolBackend.service_key_from_entity(child)
            hb.service_builders[key] = sb
            self._link_services_to_hosts(hb, child)

    def _build_component_backends(self, nb: 'NodeBackend') -> None:
        """Build component backends and link to NodeBackend via .from_entity or __init__"""
        for c in nb.entity.components:
            if isinstance(c, Software):
                SoftwareBackend.from_entity(nb, c)
            elif isinstance(c, Cookies) and isinstance(nb, HostBackend):
                CookieBackend(nb)


class NodeBackend(NodeBuilder):
    """Node building backend"""

    def __init__(self, entity: Addressable, system: SystemBackend) -> None:
        super().__init__(system)
        self.system: SystemBackend = system
        self.system.backends_by_entity[entity] = self
        self.entity = entity
        self.parent: Optional[NodeBackend] = None
        self.sw: Dict[str, SoftwareBackend] = {}

    def name(self, name: str, check_dns: bool = True) -> Self:
        if not name:
            raise ConfigurationException("Name cannot be empty")
        is_dns = check_dns and DNSName.looks_like(name)
        if is_dns:
            DNSName.validate(name)  # fail before anything is changed
        if name != self.entity.name:
            for sibling in self.entity.parent.children:
                if sibling is not self.entity and sibling.name == name:
                    raise ConfigurationException(f"Name {name} already used under {self.entity.parent.name}")
            self.entity.name = name
            self.system.renamed_(self.entity)
        if is_dns:
            self.dns(name)
        return self

    def dns(self, *names: str) -> Self:
        for name in names:
            name = name.strip()
            DNSName.validate(name)
            dn = DNSName(name)
            networks = self.entity.get_networks_for(dn)
            assert len(networks) == 1, "DNS name must be in one network"
            self.entity.addresses.add(dn)
            key = AddressAtNetwork(dn, networks[0])
            if key in self.system.entity_by_address:
                raise ConfigurationException(f"Using name many times: {dn}")
            self.system.entity_by_address[key] = self
            self.system.changed(self.entity)
        return self

    def describe(self, text: str) -> Self:
        """Describe the system by a few sentences."""
        self.entity.description = text
        self.system.changed(self.entity)
        return self

    def external_activity(self, value: ExternalActivity) -> Self:
        self.entity.set_external_activity(value)
        for e in [self.entity, *self.entity.children]:  # children get the value, too
            self.system.changed(e)
        return self

    def in_networks(self, *network: NetworkBuilder) -> Self:
        if any(a.get_ip_address() for a in self.entity.addresses):
            raise ConfigurationException(f"Cannot set network after IP addresses for {self.entity.name}")
        self.entity.networks = [n.network for n in network]
        self.system.changed(self.entity)
        return self

    def software(self, name: Optional[str] = None) -> 'SoftwareBackend':
        if name is None:
            # get existing software, if any
            existing = Software.get_software(self.entity)
            name = existing.name if existing else Software.default_name(self.entity)
        sb = self.sw.get(name)
        if sb is None:
            sb = SoftwareBackend.new(self, name)
            self.sw[name] = sb
        self.system.changed(sb.sw)
        return sb

    def __rshift__(self, target: ServiceOrGroup) -> 'ConnectionBackend':
        if isinstance(target, ServiceGroupBackend):
            c: ConnectionBackend
            for t in target.services:
                c = t.connection_(self)
            return c
        assert isinstance(target, ServiceBackend)
        return target.connection_(self)

    # Backend methods

    def new_address_(self, address: AnyAddress) -> AnyAddress:
        """Add new address to the entity"""
        networks = self.entity.get_networks_for(address)
        if not networks:
            raise ConfigurationException(f"Address {address} not in any network range of {self.entity.name}")
        self.entity.addresses.add(address)
        self.system.changed(self.entity)
        for nw in networks:
            key = AddressAtNetwork(address, nw)
            old = self.system.entity_by_address.get(key)
            if old:
                raise ConfigurationException(
                    f"Duplicate address {address}, reserved by: {old.entity.name}")
            self.system.entity_by_address[key] = self
        return address

    def new_service_(self, name: str, port: int=-1) -> Service:
        """Create new service here"""
        return Service(Service.make_name(name, port), self.entity)

    def get_software(self) -> Software:
        """Get the software entity"""
        return self.software().sw

    def __repr__(self) -> str:
        return self.entity.__repr__()

    def register_existing_addresses(self) -> None:
        """Register existing addresses to SystemBackend bookkeeping"""
        for address in self.entity.addresses:
            if not address.is_tag():
                for network in self.entity.get_networks_for(address):
                    self.system.entity_by_address[AddressAtNetwork(address, network)] = self


class ServiceBackend(NodeBackend, ServiceBuilder):
    """Service builder backend"""

    def __init__(self, host: 'HostBackend', service: Service) -> None:
        NodeBackend.__init__(self, service, host.system)
        ServiceBuilder.__init__(self, host.system)
        self.entity: Service = service
        self.parent: HostBackend = host
        self.multicast_protocol: Optional[ProtocolConfigurer] = None  # in broadcast 'source' services
        self.source_fixer: Optional[Callable[['HostBackend'], 'ServiceBackend']] = None

    @classmethod
    def from_entity(cls, host: 'HostBackend', service: Service) -> 'ServiceBackend':
        """Create a service backend for a deserialized service"""
        sb = cls(host, service)
        if isinstance(service, DHCPService):
            sb.source_fixer = DHCPBackend.dhcp_client_source
        return sb

    def type(self, value: ConnectionType) -> 'ServiceBackend':
        self.entity.con_type = value
        self.system.changed(self.entity)
        return self

    def __truediv__(self, protocol: ProtocolType) -> 'ServiceGroupBackend':
        s = self.parent / protocol
        return ServiceGroupBackend([self, s])

    # Backend methods

    def connection_(self, source: 'NodeBackend') -> 'ConnectionBackend':
        """Create connection from source to this service"""
        s = source
        if self.source_fixer:
            assert isinstance(s, HostBackend)
            s = self.source_fixer(s)
        for c in s.entity.get_parent_host().connections:
            if c.source == s.entity and c.target == self.entity:
                # referring existing connection
                return ConnectionBackend(c, (s, self))
        c = Connection(s.entity, self.entity)
        c.status = Status.EXPECTED
        c.con_type = self.entity.con_type
        for e in [s.entity, self.entity]:
            if e.status != Status.EXPECTED:
                e.status = Status.EXPECTED
                self.system.changed(e)
        s.entity.get_parent_host().connections.append(c)
        self.entity.get_parent_host().connections.append(c)
        self.system.changed(c)
        return ConnectionBackend(c, (s, self))


class ServiceGroupBackend(ServiceGroupBuilder):
    """Service group builder backend"""

    def __init__(self, services: List[ServiceBackend]) -> None:
        assert len(services) > 0, "Empty list of services"
        self.services = services

    def __truediv__(self, other: ServiceOrGroup | ProtocolType) -> 'ServiceGroupBackend':
        g = self.services.copy()
        if isinstance(other, ServiceGroupBackend):
            g.extend(other.services)
        elif isinstance(other, ServiceBackend):
            g.append(other)
        else:
            pro_type = cast(ProtocolType, other)
            system = self.services[0].system
            conf = system.get_protocol_backend(pro_type)
            g.append(conf.get_service_(self.services[0].parent))
        return ServiceGroupBackend(g)

    # Backend methods

    def __repr__(self) -> str:
        return " / ".join([f"{s.entity.name}" for s in self.services])


class HostBackend(NodeBackend, HostBuilder):
    """Host builder backend"""

    def __init__(self, entity: Host, system: SystemBackend) -> None:
        NodeBackend.__init__(self, entity, system)
        HostBuilder.__init__(self, system)
        self.entity: Host = entity
        system.hosts_by_name[entity.name] = self
        self.service_builders: Dict[Tuple[str, PortRange, Protocol, int], ServiceBackend] = {}

    @classmethod
    def new(cls, entity: Host, system: SystemBackend) -> 'HostBackend':
        """New host backend"""
        host_backend = cls(entity, system)
        entity.status = Status.EXPECTED
        system.system.children.append(entity)
        if DNSName.looks_like(entity.name):
            host_backend.name(entity.name)
        return host_backend

    @classmethod
    def from_entity(cls, entity: Host, system: SystemBackend) -> 'HostBackend':
        """Create a host backend for a deserialized host"""
        return cls(entity, system)

    def name(self, name: str, check_dns: bool = True) -> Self:
        super().name(name, check_dns)
        hosts = self.system.hosts_by_name
        for key in [k for k, hb in hosts.items() if hb is self]:
            del hosts[key]
        hosts[name] = self
        return self

    def hw(self, address: str) -> Self:
        self.new_address_(HWAddress.new(address))
        return self

    def ip(self, address: str) -> Self:
        self.new_address_(IPAddress.new(address))
        return self

    def set_addresses(self, addresses: List[str]) -> Self:
        entity = self.entity
        tag = entity.get_tag()
        new: Set[AnyAddress] = set()
        for a in addresses:
            try:
                address = Addresses.parse_address(a)
            except ValueError as e:
                raise ConfigurationException(f"Bad address '{a}'") from e
            if address.is_tag():
                if address != tag:
                    raise ConfigurationException(f"Cannot change tag of {entity.name} to {address}")
                continue
            new.add(address)
        old = {a for a in entity.addresses if not a.is_tag()}
        if tag is None and Addresses.get_prioritized(new) != Addresses.get_prioritized(old):
            raise ConfigurationException(f"Addresses change system address of {entity.name}")
        # check additions before changing anything
        for address in new - old:
            networks = entity.get_networks_for(address)
            if not networks or (isinstance(address, DNSName) and len(networks) != 1):
                raise ConfigurationException(f"Address {address} not in proper network for {entity.name}")
            for nw in networks:
                other = self.system.entity_by_address.get(AddressAtNetwork(address, nw))
                if other and other is not self:
                    raise ConfigurationException(f"Duplicate address {address}, reserved by: {other.entity.name}")
        for address in old - new:
            entity.addresses.remove(address)
            self.system.entity_by_address = {
                k: b for k, b in self.system.entity_by_address.items() if k.address != address or b is not self}
        for address in new - old:
            if isinstance(address, DNSName):
                self.dns(address.name)
            else:
                self.new_address_(address)
        self.system.changed(entity)
        return self

    def serve(self, *protocols: ProtocolType) -> Self:
        for p in protocols:
            self / p  # pylint: disable=pointless-statement
        return self

    def multicast(self, address: str, protocol: 'ProtocolConfigurer') -> MulticastConfigurer:
        return MulticastConfigurer(self, [address], protocol)

    def broadcast(self, protocol: 'ProtocolConfigurer', ipv6_all_nodes: bool=False, ipv6_all_routers: bool=False,
                  ipv6_mldv2: bool=False) -> MulticastConfigurer:
        addresses = [f"{IPAddresses.BROADCAST}"] if isinstance(protocol, (UDP, UDPBackend)) \
            else [f"{HWAddresses.BROADCAST}"]
        if ipv6_all_nodes:
            addresses.append(f"{IPAddresses.IPV6_ALL_NODES}")
        if ipv6_all_routers:
            addresses.append(f"{IPAddresses.IPV6_ALL_ROUTERS}")
        if ipv6_mldv2:
            addresses.append(f"{IPAddresses.IPV6_MLDV2}")
        return MulticastConfigurer(self, addresses, protocol)

    def os(self) -> OSBuilder:
        return OSBackend(self)

    def __lshift__(self, multicast: MulticastConfigurer) -> ConnectionBuilder:
        target = self / multicast.protocol.multicast(*multicast.addresses)
        c = multicast.source >> target
        self.system.changed(c.connection) # type: ignore[attr-defined]
        return c

    def cookies(self) -> 'CookieBackend':
        return CookieBackend(self)

    def use_data(self, *data: SensitiveDataBuilder) -> Self:
        for db in data:
            db.used_by(hosts=[self])
        return self

    def __truediv__(self, protocol: ProtocolType) -> ServiceBackend:
        conf = self.system.get_protocol_backend(protocol)
        return conf.get_service_(self)

    def ignore_name_requests(self, *name: str) -> Self:
        for n in name:
            n = n.strip()
            DNSName.validate(n)
            self.entity.ignore_name_requests.add(DNSName(n))
        self.system.changed(self.entity)
        return self

    def set_property(self, *key: str) -> Self:
        p = PropertyKey.create(key).persistent()
        self.entity.set_property(p.verdict())  # inconclusive
        return self

    def set_permissions(self, *permissions: MobilePermissions) -> Self:
        """Set permissions for a mobile application"""
        if self.entity.host_type != HostType.MOBILE:
            raise NotImplementedError("set_permissions only supports mobile at the moment")
        sw = self.get_software()
        for permission in permissions:
            sw.permissions.add(permission.value)
            key = PropertyKey.create(("permission", permission.value))
            sw.properties[key] = PropertyVerdictValue(Verdict.INCON)
        return self


class SensitiveDataBackend(SensitiveDataBuilder):
    """Sensitive data builder backend"""

    def __init__(self, parent: SystemBackend, data: List[SensitiveData]) -> None:
        super().__init__(parent)
        self.parent: SystemBackend = parent
        self.data = data
        # all sensitive data lives at least in system
        usage = StoredData.get_data(parent.system)
        for d in data:
            usage.sub_components.append(DataReference(parent.system, d))
        self.default_location = True

    def used_by(self, hosts: List[HostBuilder]) -> Self:
        if self.default_location:
            # default location is overriden
            self.default_location = False
            StoredData.get_data(self.parent.system).sub_components = []
        for h in hosts:
            assert isinstance(h, HostBackend)
            storage = StoredData.get_data(h.entity)
            for d in self.data:
                storage.sub_components.append(DataReference(h.entity, d))
        return self


class ConnectionBackend(ConnectionBuilder):
    """Connection builder backendq"""

    def __init__(self, connection: Connection, ends: Tuple[NodeBackend, ServiceBackend]) -> None:
        self.connection = connection
        self.ends = ends
        ends[0].system.backends_by_entity[connection] = self

    def logical_only(self) -> Self:
        self.connection.con_type = ConnectionType.LOGICAL
        self.ends[0].system.changed(self.connection)
        return self

    def __repr__(self) -> str:
        return self.connection.__repr__()


class NetworkBackend(NetworkBuilder):
    """Network or subnet backend"""
    def __init__(self, parent: SystemBackend, name: str="") -> None:
        super().__init__(Network(name) if name else parent.system.get_default_network())
        self.parent = parent
        self.name = name

    def mask(self, mask: str, append: bool=False) -> Self:
        ip_network = parse_ip_mask(mask)
        loopback_name = self.network.name == LOOPBACK_NETWORK_NAME
        if ip_network.is_loopback or loopback_name:
            # The loopback network is well-known, its name and IP masks must match each other.
            # Both the IPv4 (127.0.0.0/8) and IPv6 (::1/128) loopback masks are allowed, together or alone
            if ip_network not in LOOPBACK_IP_MASKS:
                raise ConfigurationException(
                    f"Loopback network must have IP mask {LOOPBACK_IP_MASK} or {LOOPBACK_IP_MASK_V6}, "
                    f"got '{mask}'")
            if not loopback_name:
                raise ConfigurationException(
                    f"Loopback network must be named '{LOOPBACK_NETWORK_NAME}', not '{self.network.name}'")
        if not append:
            # Replace any existing mask of the same IP version, keep the other version's mask intact
            self.network.ip_network = [n for n in self.network.ip_network if n.version != ip_network.version]
        self.network.ip_network.append(ip_network)
        return self

    def __repr__(self) -> str:
        return self.name


class SoftwareBackend(SoftwareBuilder):
    """Software builder backend"""

    def __init__(self, parent: NodeBackend, software: Software) -> None:
        self.parent = parent
        self.sw = software
        parent.system.backends_by_entity[software] = self

    @classmethod
    def new(cls, parent: NodeBackend, software_name: str) -> 'SoftwareBackend':
        """New software backend"""
        sw = Software.get_software(parent.entity, software_name)
        if sw is None:
            # all hosts have software
            sw = Software(parent.entity, software_name)
            parent.entity.add_component(sw)
        return cls(parent, sw)

    @classmethod
    def from_entity(cls, parent: NodeBackend, software: Software) -> 'SoftwareBackend':
        """Create a software backend for a deserialized software"""
        sb = cls(parent, software)
        parent.sw[software.name] = sb
        return sb

    def name(self, name: str) -> Self:
        if not name:
            raise ConfigurationException("Name cannot be empty")
        if name == self.sw.name:
            return self
        if Software.get_software(self.parent.entity, name):
            raise ConfigurationException(f"Software {name} already defined for {self.parent.entity.name}")
        self.sw.name = name
        for key in [k for k, sb in self.parent.sw.items() if sb is self]:
            del self.parent.sw[key]
        self.parent.sw[name] = self
        self.parent.system.changed(self.sw)
        return self

    def updates_from(self, source: Union[ConnectionBuilder, ServiceBuilder, HostBuilder]) -> Self:
        host = self.parent.entity

        cs = []
        if isinstance(source, HostBackend):
            end = source.entity
            for c in host.get_connections():
                if c.source.get_parent_host() == end or c.target.get_parent_host() == end:
                    cs.append(c)
        else:
            raise ConfigurationException(
                "Only support updates_by host implemented")
        if not cs:
            raise ConfigurationException(f"No connection between {self.parent} - {source}")
        if len(cs) != 1:
            raise ConfigurationException(
                f"Several possible connections between {self.parent} - {source}")
        self.sw.update_connections.extend(cs)
        return self

    def __sbom_from_list(self, components: List[str]) -> None:
        for c in components:
            self.sw.components[c] = SoftwareComponent(c, version="")
            key = PropertyKey("component", c)
            self.sw.properties[key] = PropertyVerdictValue(Verdict.INCON)

    def __sbom_from_file(self, statement_file_path: Path, file_path: str) -> None:
        try:
            with (statement_file_path / file_path).resolve().open("rb") as f:
                for c in SPDXJson(f).read():
                    self.sw.components[c.name] = c
                    key = PropertyKey("component", c.name)
                    self.sw.properties[key] =\
                        PropertyVerdictValue(Verdict.INCON, explanation=f"version {c.version}")
        except FileNotFoundError as e:
            raise ConfigurationException(f"Could not find SBOM file {e.filename}") from e

    def sbom(self, components: Optional[List[str]]=None, file_path: str="") -> Self:
        if not components and not file_path:
            raise ConfigurationException("Provide either components list of file")
        if file_path and not file_path.endswith(".json"):
            raise ConfigurationException("Given SBOM file must be SPDX JSON")

        if components:
            self.__sbom_from_list(components)
        else:
            statement_file_path = Path(inspect.stack()[1].filename).parent
            self.__sbom_from_file(statement_file_path, file_path)
        self.parent.system.changed(self.sw)
        return self

    # Backend methods

    def get_software(self, _name: Optional[str] = None) -> Software:
        """Get the software entity"""
        return self.sw


class CookieBackend(CookieBuilder):
    """Cookie builder backend"""

    def __init__(self, builder: HostBackend) -> None:
        self.builder = builder
        new = not any(isinstance(c, Cookies) for c in builder.entity.components)
        self.component = Cookies.cookies_for(builder.entity)
        self.builder.system.backends_by_entity[self.component] = self
        if new:
            self.builder.system.changed(self.component)

    def set(self, cookies: Dict[str, Tuple[str, str, str]]) -> Self:
        for name, p in cookies.items():
            self.component.cookies[name] = CookieData(p[0], p[1], p[2])
        self.builder.system.changed(self.component)
        return self

class ProtocolBackend:
    """Protocol configurer backend"""
    @classmethod
    def new(cls, configurer: ProtocolConfigurer) -> 'ProtocolBackend':
        """New backend for the configurer"""
        pt = configurer.__class__
        pt_cre = ProtocolConfigurers.Constructors.get(pt)
        if pt_cre is None:
            raise ValueError(f"No backend mapped for {pt}")
        be = pt_cre(configurer)
        be.networks = [n.network for n in configurer.networks]
        be.specific_address = configurer.address or Addresses.ANY
        be.multicast_target = configurer.multicast_target
        be.port_range = configurer.protocol_port_range
        assert isinstance(be, ProtocolBackend)
        return be

    def __init__(self, transport: Protocol, protocol: Protocol = Protocol.ANY, name: str="", port: int=-1) -> None:
        self.transport = transport
        self.protocol = protocol
        self.service_name = name
        self.port_to_name = True
        self.service_port = port
        self.host_type = HostType.GENERIC
        self.con_type = ConnectionType.UNKNOWN
        self.authentication = False
        self.networks: List[Network] = []
        self.specific_address: AnyAddress = Addresses.ANY
        self.external_activity: Optional[ExternalActivity] = None
        self.multicast_target: List[str] = []
        self.port_range: Optional[PortRange] = None

    def as_multicast_(self, target: ServiceBackend) -> 'ServiceBackend':
        """The protocol as multicast"""
        raise ConfigurationException(f"{self.service_name} cannot be broad/multicast")

    def get_service_(self, parent: HostBackend) -> ServiceBackend:
        """Create or get service builder"""
        key = ",".join(self.multicast_target), self.port_range or NULL_PORT_RANGE, \
            self.transport, (self.service_port if self.port_to_name else -1)
        old = parent.service_builders.get(key)
        if old:
            parent.system.changed(old.entity)
            return old
        b = self._create_service(parent)
        parent.system.changed(b.entity)
        parent.service_builders[key] = b
        b.entity.status = Status.EXPECTED
        assert b.entity.parent == parent.entity
        parent.entity.children.append(b.entity)
        if not b.entity.addresses:
            # E.g. DHCP service fills this oneself
            assert self.transport, "transport was None"
            ep_add = EndpointAddress(self.specific_address, self.transport, self.service_port)
            b.entity.addresses.add(ep_add)
        return b

    @staticmethod
    def service_key_from_entity(service: Service) -> Tuple[str, PortRange, Protocol, int]:
        """Build a key from service"""
        protocol_and_port = None
        for address in service.addresses:
            protocol_and_port = address.get_protocol_port()
            if protocol_and_port:
                break
        assert protocol_and_port, "Service must have an address with protocol and port"
        transport, port = protocol_and_port
        if service.port_range is not None or service.protocol in {Protocol.EAPOL, Protocol.ICMP}:
            port = -1
        port_range = service.port_range or NULL_PORT_RANGE
        mc = service.multicast_target.get_parseable_value() if service.multicast_target else ""
        return (mc, port_range, transport, port)

    def _create_service(self, parent: HostBackend) -> ServiceBackend:
        if self.port_range:
            # Port range instead of single port number
            if self.service_port >= 0:
                raise ConfigurationException(
                    f"Cannot define both port=<port> and use port ranges in {self.service_name}")
            self.service_port = self.port_range.get_low_port()
            self.port_to_name = False
            self.service_name = f"{self.service_name}:{self.port_range.get_name()}"
        s = ServiceBackend(
            parent,
            parent.new_service_(self.service_name, self.service_port if self.port_to_name else -1)
        )
        s.entity.match_priority = 10
        s.entity.external_activity = parent.entity.external_activity
        s.entity.host_type = self.host_type
        s.entity.con_type = self.con_type
        s.entity.port_range = self.port_range
        if self.external_activity is not None:
            s.entity.external_activity = self.external_activity
        s.entity.protocol = self.protocol
        s.entity.networks = self.networks
        if self.multicast_target:
            self.as_multicast_(s)
        return s

    def __repr__(self) -> str:
        return f"{self.service_name}"


class ARPBackend(ProtocolBackend):
    """ARP protocol backend"""

    def __init__(self, _configurer: ARP, protocol: Protocol=Protocol.ARP, broadcast_endpoint: bool=False) -> None:
        super().__init__(Protocol.ARP, name="ARP")
        self.host_type = HostType.ADMINISTRATIVE
        self.con_type = ConnectionType.ADMINISTRATIVE
        self.broadcast_endpoint = broadcast_endpoint
        # ARP make requests and replies
        self.external_activity = ExternalActivity.UNLIMITED

    def get_service_(self, parent: HostBackend) -> ServiceBackend:
        if self.broadcast_endpoint:
            return super().get_service_(parent)
        host_s = super().get_service_(parent)
        # ARP can be broadcast, get or create the broadcast host and service
        bc_node = parent.system.get_host_(
            f"{HWAddresses.BROADCAST}", description="Broadcast")
        bc_s_key = ("", NULL_PORT_RANGE, self.transport, self.service_port)
        bc_s = bc_node.service_builders.get(bc_s_key)
        # Three entities:
        # host_s: ARP service at host
        # bc_node: Broadcast logical node
        # bc_s: ARP service a the broadcast node
        if not bc_s:
            # create ARP service
            bc_node.new_address_(HWAddresses.BROADCAST)
            # anyone can make broadcasts (it does not reply)
            bc_node.entity.external_activity = ExternalActivity.OPEN
            bc_node.entity.host_type = HostType.ADMINISTRATIVE
            bc_node.entity.status = Status.EXTERNAL
            # ARP service at the broadcast node, but avoid looping back to ARPBackend
            bc_s = ARPBackend(ARP(), broadcast_endpoint=True).get_service_(bc_node)
            bc_s.entity.host_type = HostType.ADMINISTRATIVE
            bc_s.entity.con_type = ConnectionType.ADMINISTRATIVE
            bc_s.entity.external_activity = bc_node.entity.external_activity
            assert self.external_activity, "external activity was None"
            host_s.entity.external_activity = self.external_activity
        c_ok = any(c.source == host_s.entity for c in host_s.entity.get_parent_host().connections)
        if not c_ok:
            server_to_bc = host_s >> bc_s
            server_to_bc.connection.status = Status.EXTERNAL  # ARP requests not so interesting
            server_to_bc.connection.target.status = Status.EXTERNAL
        # Now we return the ARP service
        # - Earlier we returned the broadcast service, which is not logical
        return host_s


class DHCPBackend(ProtocolBackend):
    """DHCP protocol backend"""

    def __init__(self, configurer: DHCP) -> None:
        super().__init__(Protocol.UDP, port=configurer.port, protocol=Protocol.DHCP, name="DHCP")
        # DHCP requests go to broadcast, thus the reply looks like request
        self.external_activity = ExternalActivity.UNLIMITED

    @staticmethod
    def dhcp_client_source(host: 'HostBackend') -> ServiceBackend:
        """Create a source fixer for DHCP"""
        # DHCP client uses specific port 68 for requests
        src = UDP(port=68, name="DHCP")
        cs = host / src
        cs.entity.host_type = HostType.ADMINISTRATIVE
        cs.entity.con_type = ConnectionType.ADMINISTRATIVE
        cs.entity.client_side = True
        return cs

    def _create_service(self, parent: HostBackend) -> ServiceBackend:
        host_s = ServiceBackend(parent, DHCPService(parent.entity))
        host_s.entity.match_priority = 10
        host_s.entity.networks = self.networks
        assert self.external_activity, "external activity was None"
        host_s.entity.external_activity = self.external_activity

        host_s.source_fixer = DHCPBackend.dhcp_client_source
        return host_s


class DNSBackend(ProtocolBackend):
    """DNS protocol backend"""

    def __init__(self, configurer: DNS) -> None:
        super().__init__(Protocol.UDP, port=configurer.port, protocol=Protocol.DNS, name="DNS")
        self.external_activity = ExternalActivity.OPEN
        self.captive_portal = configurer.captive

    def _create_service(self, parent: HostBackend) -> ServiceBackend:
        dns_s = DNSService(parent.entity)
        dns_s.captive_portal = self.captive_portal
        s = ServiceBackend(parent, dns_s)
        s.entity.match_priority = 10
        s.entity.networks = self.networks
        assert self.external_activity, "external activity was None"
        s.entity.external_activity = self.external_activity
        return s


class EAPOLBackend(ProtocolBackend):
    """EAPOL protocol backend"""

    def __init__(self, configurer: EAPOL) -> None:
        super().__init__(Protocol.ETHERNET, port=0x888e, protocol=Protocol.EAPOL, name=configurer.name)
        self.host_type = HostType.ADMINISTRATIVE
        self.con_type = ConnectionType.ADMINISTRATIVE
        self.external_activity = ExternalActivity.OPEN
        self.port_to_name = False


class FTPBackend(ProtocolBackend):
    """FTP protocol backend"""

    def __init__(self, configurer: FTP) -> None:
        super().__init__(Protocol.TCP, port=configurer.port, protocol=Protocol.FTP, name=configurer.name)


class HTTPBackend(ProtocolBackend):
    """HTTP protocol backend"""

    def __init__(self, configurer: HTTP) -> None:
        super().__init__(Protocol.TCP, port=configurer.port, protocol=Protocol.HTTP, name=configurer.name)
        self.authentication = bool(configurer.auth)
        self.redirect_only = False

    def get_service_(self, parent: HostBackend) -> ServiceBackend:
        s = super().get_service_(parent)
        if self.redirect_only:
            # persistent property
            s.entity.set_property(Properties.HTTP_REDIRECT.verdict(
                explanation="HTTP redirect to TLS"))
        return s


class ICMPBackend(ProtocolBackend):
    """ICMP protocol backend"""

    def __init__(self, configurer: ICMP) -> None:
        super().__init__(Protocol.IP, port=1, protocol=Protocol.ICMP, name=configurer.name)
        self.external_activity = ExternalActivity.OPEN
        self.port_to_name = False

    def _create_service(self, parent: HostBackend) -> ServiceBackend:
        s = super()._create_service(parent)
        s.entity.name = "ICMP"  # a bit of hack...
        s.entity.networks = self.networks
        s.entity.host_type = HostType.ADMINISTRATIVE
        s.entity.con_type = ConnectionType.ADMINISTRATIVE
        # ICMP can be a service for other hosts
        assert self.external_activity, "external activity was None"
        s.entity.external_activity = max(
            self.external_activity, parent.entity.external_activity)
        return s


class IPBackend(ProtocolBackend):
    """IP protocol backend"""

    def __init__(self, configurer: IP) -> None:
        super().__init__(Protocol.IP, port=configurer.ip_protocol, name=configurer.name)
        self.configurer = configurer
        if configurer.administration:
            self.host_type = HostType.ADMINISTRATIVE
            self.con_type = ConnectionType.ADMINISTRATIVE

    def as_multicast_(self, target: ServiceBackend) -> 'ServiceBackend':
        target_spec = self.configurer.multicast_target
        assert target_spec, "multicast_target was empty"
        multicast = MulticastTarget.from_specs(target_spec)
        if len(target_spec) > 1:
            if self.configurer.name == "IP":
                raise ConfigurationException(
                    "Multiple multicast targets require an explicit name, e.g. IP(name='...', ...)")
        else:
            target.entity.name += f" {multicast.get_parseable_value()}"
        target.entity.multicast_target = multicast
        return target


class MQTTBackend(ProtocolBackend):
    """MQTT protocol backend"""

    def __init__(self, configurer: MQTT) -> None:
        super().__init__(Protocol.TCP, port=configurer.port, protocol=Protocol.MQTT, name=configurer.name)
        if configurer.tls:
            self.authentication = True
            self.con_type = ConnectionType.ENCRYPTED


class TLSBackend(ProtocolBackend):
    """TLS protocol backend"""

    def __init__(self, configurer: TLS) -> None:
        super().__init__(Protocol.TCP, port=configurer.port, protocol=Protocol.TLS, name=configurer.name)
        self.authentication = bool(configurer.auth)
        self.con_type = ConnectionType.ENCRYPTED


class NTPBackend(ProtocolBackend):
    """NTP protocol backend"""

    def __init__(self, configurer: NTP) -> None:
        super().__init__(Protocol.UDP, port=configurer.port, protocol=Protocol.NTP, name=configurer.name)
        self.host_type = HostType.ADMINISTRATIVE
        self.con_type = ConnectionType.ADMINISTRATIVE
        self.external_activity = ExternalActivity.OPEN


class SSHBackend(ProtocolBackend):
    """SSH protocol backend"""

    def __init__(self, configurer: SSH) -> None:
        super().__init__(Protocol.TCP, port=configurer.port, protocol=Protocol.SSH, name=configurer.name)
        self.authentication = True
        self.con_type = ConnectionType.ENCRYPTED


class TCPBackend(ProtocolBackend):
    """TCP protocol backend"""

    def __init__(self, configurer: TCP) -> None:
        super().__init__(Protocol.TCP, port=configurer.port, name=configurer.name)
        if configurer.administrative:
            self.host_type = HostType.ADMINISTRATIVE
            self.con_type = ConnectionType.ADMINISTRATIVE


class UDPBackend(ProtocolBackend):
    """UDP protocol backend"""

    def __init__(self, configurer: UDP) -> None:
        super().__init__(Protocol.UDP, port=configurer.port, name=configurer.name)
        self.configurer = configurer
        if configurer.administrative:
            self.host_type = HostType.ADMINISTRATIVE
            self.con_type = ConnectionType.ADMINISTRATIVE

    def as_multicast_(self, target: ServiceBackend) -> 'ServiceBackend':
        target_spec = self.configurer.multicast_target
        assert target_spec, "multicast_target was empty"
        multicast = MulticastTarget.from_specs(target_spec)
        if len(target_spec) > 1:
            if self.configurer.name == "UDP":
                raise ConfigurationException(
                    "Multiple multicast targets require an explicit name, e.g. UDP(name='...', ...)")
        else:
            target.entity.name += f" {multicast.get_parseable_value()}"
        target.entity.multicast_target = multicast
        return target


class BLEAdvertisementBackend(ProtocolBackend):
    """BLE advertisement backend"""

    def __init__(self, configurer: BLEAdvertisement) -> None:
        super().__init__(Protocol.BLE, port=configurer.event_type,
                         name=configurer.name, protocol=Protocol.BLE)
        self.configurer = configurer

    def as_multicast_(self, target: ServiceBackend) -> 'ServiceBackend':
        target_spec = self.configurer.multicast_target
        assert target_spec, "multicast_target was empty"
        multicast = MulticastTarget(fixed_addresses=[Addresses.BLE_Ad])
        target.entity.multicast_target = multicast
        return target


class ProprietaryProtocolBackend(ProtocolBackend):
    """Proprietary protocol backend"""

    def __init__(self, configurer: Proprietary) -> None:
        super().__init__(Protocol.OTHER, port=configurer.port, name=configurer.name)
        self.configurer = configurer

    def as_multicast_(self, target: ServiceBackend) -> 'ServiceBackend':
        target_spec = self.configurer.multicast_target
        assert target_spec, "multicast_target was empty"
        multicast = MulticastTarget(fixed_addresses=[PseudoAddress(a) for a in target_spec])
        target.entity.multicast_target = multicast
        return target


class ProtocolConfigurers:
    """Protocol configurers and backends"""
    Constructors = {
        ARP: ARPBackend,
        DHCP: DHCPBackend,
        DNS: DNSBackend,
        EAPOL: EAPOLBackend,
        FTP: FTPBackend,
        HTTP: HTTPBackend,
        ICMP: ICMPBackend,
        IP: IPBackend,
        MQTT: MQTTBackend,
        TLS: TLSBackend,
        NTP: NTPBackend,
        SSH: SSHBackend,
        TCP: TCPBackend,
        UDP: UDPBackend,
        BLEAdvertisement: BLEAdvertisementBackend,
        Proprietary: ProprietaryProtocolBackend,
    }


class OSBackend(OSBuilder):
    """OS builder backend"""
    def __init__(self, parent: HostBackend) -> None:
        self.component = OperatingSystem.get_os(parent.entity)

    def processes(self, owner_process: Dict[str, List[str]]) -> Self:
        assert self.component, "component was None"
        self.component.process_map.update(owner_process)
        return self


class IgnoreRulesBackend(IgnoreRulesBuilder):
    """Collection of ignore rules"""
    def __init__(self) -> None:
        self.ignore_rules = IgnoreRules()

    def new_rule(self, file_type: str) -> Self:
        """Create a new rule"""
        self.ignore_rules.new_rule(file_type)
        return self

    def properties(self, *properties: Tuple[str, ...]) -> Self:
        self.ignore_rules.properties(*properties)
        return self

    def at(self, *locations: Union[SystemBuilder, NodeBuilder, ConnectionBuilder]) -> Self:
        for location in locations:
            if isinstance(location, SystemBackend):
                self.ignore_rules.at(location.system)
            elif isinstance(location, NodeBackend):
                self.ignore_rules.at(location.entity)
            elif isinstance(location, SoftwareBackend):
                self.ignore_rules.at(location.sw)
            elif isinstance(location, ConnectionBackend):
                self.ignore_rules.at(location.connection)
            else:
                raise ConfigurationException(f"Unsupported value given ({location})")
        return self

    def because(self, explanation: str) -> Self:
        self.ignore_rules.because(explanation)
        return self

    def get_rules(self) -> IgnoreRules:
        """Get the ignore rules"""
        return self.ignore_rules


class SystemBackendRunner(SystemBackend):
    """Backend for system builder"""

    def _parse_arguments(self, custom_arguments: Optional[List[str]] = None) -> argparse.Namespace:
        """Parse command line arguments"""
        parser = argparse.ArgumentParser()
        parser.add_argument("--read", "-r", action="append",
                            help="Read tool output from batch directories")
        parser.add_argument("--help-tools", action="store_true",
                            help="List tools read from batch")
        parser.add_argument("--def-loads", "-L", type=str,
                            help="Comma-separated list of tools to load")
        parser.add_argument("--with-files", "-w", action="store_true", help="Show relevant result files for verdicts")
        parser.add_argument("-s", "--show", type=lambda s: s.split(","), default=[],
                            help="Show additional info in output. Valid values: all, properties, ignored, irrelevant")
        parser.add_argument("--no-truncate", action="store_true",
                            help="Disables output text truncation")
        parser.add_argument("-c", "--color", action="store_true",
                            help="Keep colors in output even when output is piped")
        parser.add_argument("-C", "--create-diagram", const="png", nargs="?", choices=["png", "jpg", "pdf"],
                            help="Creat a diagram of a security statement with given file format. Default is png")
        parser.add_argument("-S", "--show-diagram", const="png", nargs="?", choices=["png", "jpg", "pdf"],
                            help="Display the visualizer's output. Can also set file format. Default is png")
        parser.add_argument("-N", "--diagram-name", type=str,
                            help="File name for created diagram. Default is the system's name")
        parser.add_argument("-l", "--log", dest="log_level", choices=['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'],
                            help="Set the logging level", default=None)
        parser.add_argument("-W", "--write-statement", type=Path,
                            help="Dump JSON serialized security statement to given file")
        parser.add_argument("-R", "--read-statement", type=Path,
                            help="Read JSON serialized security statement from file. Use only with Toolsaf main.py")
        parser.add_argument("-u", "--upload", action="store_true",
                            help="Upload statement.")
        parser.add_argument("--key-path", type=Path,
                            help="Custom path to API key file")
        parser.add_argument("--api-key", type=str,
                            help="API key. Overrides the API key file")
        parser.add_argument("--api-url", type=str,
                            help="API URL. Overrides the API URL file")
        parser.add_argument("--insecure", action="store_true",
                            help="Allow insecure server connections")
        parser.add_argument(
            "--log-events", action="store_true", help="Log events")

        args = parser.parse_args(custom_arguments)
        logging.basicConfig(format='%(message)s', level=getattr(
            logging, args.log_level or 'INFO'))
        return args

    @classmethod
    def load(cls, file_path: str) -> 'SystemBackendRunner':
        """Load a serialized security statement from a file"""
        system_data, _ = cls.read_serialized_statement(Path(file_path))
        serializer = SystemSerializer()
        serializer.deserialize_list(system_data)
        return cast('SystemBackendRunner', cls.from_entity(serializer.model_map[""]))

    def run(self, custom_arguments: Optional[List[str]] = None) -> None:
        """Model is ready, run the checks, return data for programmatic caller"""
        args = self._parse_arguments(custom_arguments)

        events = []

        self.system.ignore_rules = self.ignore_backend.get_rules()
        if args.read_statement:
            # Ensure the system is empty
            assert len(self.system.get_hosts()) == 0, "System is not empty"
            assert len(self.system.children) == 0, "System is not empty"

            # Read serialized security statement
            json_path = cast(Path, args.read_statement)

            print(f"Reading security statement from {json_path}")
            system_data, event_data = self.read_serialized_statement(json_path)

            # Deserialize the security statement
            system_serializer = SystemSerializer()
            for record in system_data:
                system_serializer.deserialize(record)
            self.system = system_serializer.model_map[""]
            assert isinstance(self.system, IoTSystem), "Deserialized system is not an IoTSystem"

            event_serializer = EventSerializer(self.system)
            for record in event_data:
                if (event := event_serializer.deserialize(record)) is not None:
                    events.append(event)  # None for event of removed entity

        self.finish_()

        event_logger = EventLogger(Inspector(self.system, self.system.ignore_rules))

        for event in events:
            if not isinstance(event, EvidenceSource):
                event_logger.consume(event)

        if args.log_events:
            # print event log
            event_logger.event_logger = logging.getLogger("events")

        label_filter = LabelFilter(args.def_loads or "")

        # load file batches, if defined
        batch_import = BatchImporter(event_logger, label_filter=label_filter)
        for in_file in args.read or []:
            batch_import.import_batch(Path(in_file))

        self.system.check_unique_system_addresses()  # after loading and inspecting data

        if args.help_tools:
            # print help and exit
            for label, sl in sorted(batch_import.evidence.items()):
                sl_s = ", ".join(sorted(set(s.name for s in sl)))
                print(f"{label:<20} {sl_s}")
            return

        if args.write_statement:
            serializer_version = "2.0"
            serialized_statement: Dict[str, List[Any]] = {}
            # dump security statement JSON
            serialized_statement[serializer_version] = SystemSerializer().serialize(self.system)
            # dump events, if any
            if event_logger.logs:
                event_serializer = EventSerializer(self.system)
                for log in event_logger.logs:
                    for event in event_serializer.serialize(log.event):
                        serialized_statement[serializer_version].append(event)
            json.dump(serialized_statement, args.write_statement.open("w"), indent=4)
            print(f"Security statement written to {args.write_statement}")

        if not args.write_statement:
            with_files = bool(args.with_files)
            report = Report(event_logger)
            report.source_count = 3 if with_files else 0
            report.show = args.show
            report.no_truncate = bool(args.no_truncate)
            report.use_color_flag = bool(args.color)
            report.print_report(sys.stdout)

        if args.create_diagram is not None or args.show_diagram is not None:
            self.diagram.set_outformat(args.create_diagram, args.show_diagram)
            self.diagram.set_file_name(args.diagram_name)
            self.diagram.show = bool(args.show_diagram)
            self.diagram.create_diagram()

        if args.upload:
            uploader = Uploader(self.system, allow_insecure=args.insecure)
            uploader.do_upload_pre_procedures(args.key_path, args.api_url, args.api_key)
            uploader.upload_statement()

            system_serializer = SystemSerializer()
            uploader.upload_system(system_serializer.serialize(self.system))

            if event_logger.logs:
                event_serializer = EventSerializer(self.system)
                serialized_events: List[Dict[str, Any]] = []
                for log in event_logger.logs:
                    serialized_events += event_serializer.serialize(log.event)
                uploader.upload_logs(serialized_events)
