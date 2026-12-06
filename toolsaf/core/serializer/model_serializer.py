"""Model (de)serialization"""
from typing import (
    Callable, Dict, Any, Optional, List, Annotated, Union, Literal, Set, Tuple
)
import logging
import ipaddress
from pydantic import (
    BaseModel, ConfigDict, Field, TypeAdapter, field_validator, model_validator,
    IPvAnyNetwork
)

from toolsaf.common.entity import Entity
from toolsaf.common.basics import Status, ExternalActivity, HostType, ConnectionType
from toolsaf.common.address import Addresses, Protocol, DNSName, Network, AnyAddress, EntityTag, IPxNetwork
from toolsaf.common.property import PropertyKey
from toolsaf.common.android import MobilePermissions
from toolsaf.core.model import (
    NetworkNode, IoTSystem, Addressable, Host, Service,
    NodeComponent, Connection
)
from toolsaf.core.address_ranges import MulticastTarget, PortRange
from toolsaf.core.ignore_rules import IgnoreRules, IgnoreRule
from toolsaf.core.services import DHCPService, DNSService
from toolsaf.core.components import Software, SoftwareComponent, Cookies, CookieData
from toolsaf.core.serializer.types import (
    LongNameType, NameType, ComponentNameType, DescriptionType, MatchPriorityType, NetworkAddressType,
    SystemAddressType, UploadTagType, NETWORK_ADDRESS_PREFIX, validate_property_keys
)

LOGGER = logging.getLogger(__name__)


def get_network_address(network_name: str) -> str:
    """Get a "system address" for a network"""
    return f"{NETWORK_ADDRESS_PREFIX}{network_name}"


class SystemSerializer:
    """Serialize and deserialize IoT systems and their contents"""
    def __init__(self) -> None:
        self.model_map: Dict[str, Any] = {} # sys_addr, model object
        self.serializer_map: Dict[type, Callable[..., None]] = {
            IoTSystem: self._serialize_iot_system,
            Host: self._serialize_host,
            Service: self._serialize_service,
            DHCPService: self._serialize_dhcp_service,
            DNSService: self._serialize_dns_service,
            Software: self._serialize_software,
            Cookies: self._serialize_cookies,
            Connection: self._serialize_connection,
            Network: self._serialize_network,
        }
        self._queue: List[Any] = []

        self._raw_data_map: Dict[str, Dict[str, Any]] = {}
        self._resolving: Set[str] = set()

    def serialize(self, obj: Any) -> List[Dict[str, Any]]:
        """Serialize an object and its children to JSON"""
        result: List[Dict[str, Any]] = []
        if isinstance(obj, NetworkNode):
            # Networks first, network nodes refer to them by name
            result.extend(self._serialize_networks(obj))
        stack = [obj]
        while stack:
            self._queue = []
            obj = stack.pop()
            if not (serializer := self.serializer_map.get(type(obj))):
                LOGGER.debug("No serializer found for object of type %s", type(obj))
                continue
            serialized: Dict[str, Any] = {}
            serializer(obj, serialized)
            result.append(serialized)
            if self._queue:
                stack.extend(reversed(self._queue)) # Depth first
        return result

    def serialize_object(self, obj: Any) -> Optional[Dict[str, Any]]:
        """Serialize a single object without its children, None if not serializable"""
        if not (serializer := self.serializer_map.get(type(obj))):
            LOGGER.debug("No serializer found for object of type %s", type(obj))
            return None
        serialized: Dict[str, Any] = {}
        serializer(obj, serialized)
        self._queue = [] # Clear just in case
        return serialized

    @staticmethod
    def order_key(obj: Any) -> Tuple[int, int, str]:
        """Sort key to put parents before children: networks, system, hosts, services, components, connections"""
        if isinstance(obj, Network):
            return 0, 0, get_network_address(obj.name)
        address = obj.get_system_address()
        match obj:
            case IoTSystem():
                rank = 1
            case Host():
                rank = 2
            case Service():
                rank = 3
            case NodeComponent():
                rank = 4
            case _:
                rank = 5
        # nested services and components after their parents
        return rank, len(address.segments), address.get_parseable_value()

    def deserialize(self, data: Dict[str, Any]) -> Any:
        """Deserialize an object from JSON"""
        dto = NODE_ADAPTER.validate_python(data)
        model = dto.to_model(self.model_map)
        self._check_address(model, dto.address)
        return model

    def deserialize_list(self, data: List[Dict[str, Any]]) -> List[Any]:
        """Deserialize a list of objects from JSON. Lazily loads object dependencies"""
        try:
            self._raw_data_map = {item["address"]: item for item in data}
        except KeyError as e:
            raise ValueError("Each item must have an address field") from e
        self._resolving.clear()
        self.model_map.clear()
        for address in self._raw_data_map:
            self._deserialize(address)
        return list(self.model_map.values())

    def _deserialize(self, address: str) -> Any:
        """Deserialize an object and its dependencies"""
        if address in self.model_map:
            return self.model_map[address]
        if address in self._resolving:
            raise ValueError(f"Circular reference at address {address}")
        if address not in self._raw_data_map:
            raise ValueError(f"Address {address} not found in data")

        self._resolving.add(address)
        dto = NODE_ADAPTER.validate_python(self._raw_data_map[address])

        if (parent_address := getattr(dto, "parent_address", None)) is not None:
            self._deserialize(parent_address)
        if hasattr(dto, "source_address"):
            self._deserialize(dto.source_address)
        if hasattr(dto, "target_address"):
            self._deserialize(dto.target_address)
        for network_name in getattr(dto, "networks", []):
            self._deserialize(get_network_address(network_name))

        model = dto.to_model(self.model_map)
        self._check_address(model, address)
        self.model_map[address] = model # Ensure everything ends up here
        self._resolving.remove(address)
        return model

    @staticmethod
    def _check_address(model: Any, address: str) -> None:
        """Check that deserialized entity resolves to the system address it was serialized with"""
        if not isinstance(model, Entity):
            return  # networks have their own addressing
        resolved = model.get_system_address().get_parseable_value()
        if resolved != address:
            # Only warn, as JSON written before deterministic address prioritization may have
            # picked another one of equally prioritized addresses, e.g. one of two DNS names
            LOGGER.warning("Deserialized entity address '%s' does not match '%s'", resolved, address)

    def _serialize_entity(self, obj: Entity, data: Dict[str, Any]) -> None:
        """Serialize common entity fields"""
        data.update({
            "long_name": obj.long_name()
        })

    def _serialize_network_node(self, obj: NetworkNode, data: Dict[str, Any]) -> None:
        """Serialize network node"""
        self._serialize_entity(obj, data)
        data.update({
            "name": obj.name,
            "description": obj.description,
            "match_priority": obj.match_priority,
            "address": obj.get_system_address().get_parseable_value(),
            "host_type": obj.host_type,
            "status": obj.status.value,
            "external_activity": obj.external_activity.value
        })
        if obj.networks:
            data["networks"] = [n.name for n in obj.networks]

        for child in obj.children:
            self._queue.append(child)

        for component in obj.components:
            self._queue.append(component)

    def _serialize_addressable(self, obj: Addressable, data: Dict[str, Any]) -> None:
        """Serialize addressable"""
        self._serialize_network_node(obj, data)
        addresses = [a.get_parseable_value() for a in obj.addresses if not a.is_tag()]
        if (tag := obj.get_tag()) and not isinstance(obj, Service):
            addresses.append(tag.get_parseable_value())
        data.update({
            "addresses": addresses,
            "parent_address": obj.parent.get_system_address().get_parseable_value(),
            "any_host": obj.any_host
        })

    def _serialize_ignore_rules(self, obj: IgnoreRules, data: Dict[str, Any]) -> None:
        """Serialize ignore rules"""
        rules: Dict[str, List[Dict[str, Any]]] = {}
        for file_type in obj.rules:
            rules[file_type] = []
            for rule in obj.rules[file_type]:
                rules[file_type].append({
                    "properties": [p.get_name() for p in rule.properties],
                    "at": list(rule.at),
                    "explanation": rule.explanation
                })
        data["ignore_rules"] = {"rules": rules}

    def _serialize_iot_system(self, obj: IoTSystem, data: Dict[str, Any]) -> None:
        """Serialize IoT system"""
        self._serialize_network_node(obj, data)
        self._serialize_ignore_rules(obj.ignore_rules, data)
        data.update({
            "type": "system",
            "upload_tag": obj.upload_tag
        })

        # Add connections at the end of the queue
        for connection in obj.get_connections():
            self._queue.append(connection)

    def _serialize_host(self, obj: Host, data: Dict[str, Any]) -> None:
        """Serialize host"""
        self._serialize_addressable(obj, data)
        data.update({
            "type": "host",
            "ignore_name_requests": [dns_name.name for dns_name in obj.ignore_name_requests]
        })

    def _serialize_service(self, obj: Service, data: Dict[str, Any]) -> None:
        """Serialize service"""
        self._serialize_addressable(obj, data)
        data.update({
            "type": "service",
            "protocol": obj.protocol.value if obj.protocol else None,
            "con_type": obj.con_type.value,
            "client_side": obj.client_side,
            "multicast_target": obj.multicast_target.get_parseable_value() if obj.multicast_target else None,
            "port_range": obj.port_range.get_parseable_value() if obj.port_range else None,
            "reply_from_other_address": obj.reply_from_other_address
        })

    def _serialize_dhcp_service(self, obj: DHCPService, data: Dict[str, Any]) -> None:
        """Serialize DHCP service"""
        self._serialize_service(obj, data)
        data["type"] = "dhcp-service"

    def _serialize_dns_service(self, obj: DNSService, data: Dict[str, Any]) -> None:
        """Serialize DNS service"""
        self._serialize_service(obj, data)
        data["type"] = "dns-service"

    def _serialize_node_component(self, obj: NodeComponent, data: Dict[str, Any]) -> None:
        """Serialize node component"""
        self._serialize_entity(obj, data)
        data.update({
            "name": obj.name,
            "address": obj.get_system_address().get_parseable_value(),
            "status": obj.status.value,
            "parent_address": obj.entity.get_system_address().get_parseable_value()
        })

    def _serialize_software(self, obj: Software, data: Dict[str, Any]) -> None:
        """Serialize software"""
        self._serialize_node_component(obj, data)
        data.update({
            "type": "sw",
            "components": [{
                "key": key,
                "name": component.name,
                "version": component.version
            } for key, component in obj.components.items()],
            "permissions": list(obj.permissions)
        })

    def _serialize_cookies(self, obj: Cookies, data: Dict[str, Any]) -> None:
        """Serialize cookies"""
        self._serialize_node_component(obj, data)
        data.update({
            "type": "cookies",
            "cookies": {
                key: {
                    "domain": cookie.domain,
                    "path": cookie.path,
                    "explanation": cookie.explanation
                } for key, cookie in obj.cookies.items()
            }
        })

    def _serialize_connection(self, obj: Connection, data: Dict[str, Any]) -> None:
        """Serialize connection"""
        data.update({
            "type": "connection",
            "name": obj.target.name,
            "long_name": obj.long_name(),
            "address": obj.get_system_address().get_parseable_value(),
            "source_address": obj.source.get_system_address().get_parseable_value(),
            "target_address": obj.target.get_system_address().get_parseable_value(),
            "con_type": obj.con_type.value,
            "status": obj.status.value
        })

    @classmethod
    def _serialize_ip_masks(cls, masks: List[IPxNetwork]) -> Optional[Union[str, List[str]]]:
        """Serialize network IP masks - a single mask as a plain string (legacy-compatible), else a list"""
        if not masks:
            return None
        if len(masks) == 1:
            return masks[0].exploded
        return [m.exploded for m in masks]

    def _serialize_network(self, obj: Network, data: Dict[str, Any]) -> None:
        """Serialize network"""
        data.update({
            "type": "network",
            "name": obj.name,
            "address": get_network_address(obj.name),
            # A single mask stays a plain string for backward compatibility, multiple become a list
            "ip_mask": self._serialize_ip_masks(obj.ip_network)
        })

    def _serialize_networks(self, node: NetworkNode) -> List[Dict[str, Any]]:
        """Serialize all networks used by a network node and its children"""
        networks: Dict[str, Network] = {}
        self._collect_networks(node, networks)
        result = []
        for network in networks.values():
            data: Dict[str, Any] = {}
            self._serialize_network(network, data)
            result.append(data)
        return result

    def _collect_networks(self, node: NetworkNode, into: Dict[str, Network]) -> None:
        """Collect networks of a network node and its children, by network address"""
        for network in node.networks:
            address = get_network_address(network.name)
            if (old := into.get(address)) is None:
                into[address] = network
            elif set(old.ip_network) != set(network.ip_network):
                raise ValueError(
                    f"Two networks named '{network.name}', ip masks {old.ip_network} and {network.ip_network}")
        for child in node.children:
            self._collect_networks(child, into)


class BaseDTO(BaseModel):
    """Base DTO"""
    model_config = ConfigDict(
        from_attributes=True,
        extra="ignore",
        str_strip_whitespace=True
    )


class EntityDTO(BaseDTO):
    """DTO for Entity"""
    long_name: LongNameType


class NetworkNodeDTO(EntityDTO):
    """DTO for NetworkNode"""
    name: NameType
    description: DescriptionType
    match_priority: MatchPriorityType
    address: SystemAddressType
    host_type: HostType
    status: Status
    external_activity: ExternalActivity
    networks: List[NameType] = []

    def populate(self, model: NetworkNode, model_map: Dict[str, Any]) -> None:
        """Populate a network node model from this DTO"""
        model.name = self.name
        model.description = self.description
        model.match_priority = self.match_priority
        model.host_type = self.host_type
        model.status = self.status
        model.external_activity = self.external_activity
        if self.networks:
            # No networks means 'same as parent', keep the defaults the model was created with
            try:
                model.networks = [model_map[get_network_address(n)] for n in self.networks]
            except KeyError as e:
                raise ValueError(f"Network {e} must be deserialized before node '{self.address}'") from e
        model_map[self.address] = model


class IgnoreRuleDTO(BaseDTO):
    """DTO for IgnoreRule"""
    properties: List[str]
    at: List[SystemAddressType]
    explanation: DescriptionType

    @field_validator("properties")
    @classmethod
    def validate_properties(cls, properties: List[str]) -> List[str]:
        """Validate property keys"""
        validate_property_keys(properties)
        return properties


class IgnoreRulesDTO(BaseDTO):
    """DTO for IgnoreRules"""
    rules: Dict[NameType, List[IgnoreRuleDTO]] # file type, related rules


class IoTSystemDTO(NetworkNodeDTO):
    """DTO for IoTSystem"""
    type: Literal["system"] = "system"
    upload_tag: UploadTagType
    ignore_rules: IgnoreRulesDTO

    def to_model(self, model_map: Dict[str, Any]) -> IoTSystem:
        """Create and populate an IoTSystem from this DTO"""
        model = IoTSystem()
        super().populate(model, model_map)
        model.upload_tag = self.upload_tag
        for file_type, rules in self.ignore_rules.rules.items():
            model.ignore_rules.rules[file_type] = [IgnoreRule(
                file_type=file_type,
                properties={PropertyKey.parse(p) for p in rule.properties},
                at=set(rule.at),
                explanation=rule.explanation
            ) for rule in rules]
        return model


class AddressableDTO(NetworkNodeDTO):
    """DTO for Addressable"""
    addresses: List[AnyAddress]
    parent_address: SystemAddressType
    any_host: bool

    def populate(self, model: NetworkNode, model_map: Dict[str, Any]) -> None:
        """Populate an addressable model from this DTO"""
        super().populate(model, model_map)
        assert isinstance(model, Addressable)
        model.addresses = set(self.addresses)
        model.parent = model_map[self.parent_address]
        model.parent.children.append(model)
        model.any_host = self.any_host


class HostDTO(AddressableDTO):
    """DTO for Host"""
    type: Literal["host"] = "host"
    ignore_name_requests: List[DNSName] = []

    def to_model(self, model_map: Dict[str, Any]) -> Host:
        """Create and populate a Host from this DTO"""
        model = Host(parent=model_map[self.parent_address], name=self.name)
        super().populate(model, model_map)
        for dns_name in self.ignore_name_requests:
            model.ignore_name_requests.add(dns_name)
        return model


class ServiceDTO(AddressableDTO):
    """DTO for Service"""
    type: Literal["service"] = "service"
    protocol: Optional[Protocol]
    con_type: ConnectionType
    client_side: bool
    multicast_target: Optional[MulticastTarget] = None
    port_range: Optional[PortRange] = None
    reply_from_other_address: bool

    def populate(self, model: NetworkNode, model_map: Dict[str, Any]) -> None:
        """Populate a service model from this DTO"""
        super().populate(model, model_map)
        assert isinstance(model, Service)
        model.protocol = self.protocol
        model.con_type = self.con_type
        model.client_side = self.client_side
        model.multicast_target = self.multicast_target
        model.port_range = self.port_range
        model.reply_from_other_address = self.reply_from_other_address

    def to_model(self, model_map: Dict[str, Any]) -> Service:
        """Create and populate a Service from this DTO"""
        model = Service(name=self.name, parent=model_map[self.parent_address])
        self.populate(model, model_map)
        return model


class DHCPServiceDTO(ServiceDTO):
    """DTO for DHCPService"""
    type: Literal["dhcp-service"] = "dhcp-service"  # type: ignore[assignment]

    def to_model(self, model_map: Dict[str, Any]) -> DHCPService:
        """Create and populate a DHCPService from this DTO"""
        model = DHCPService(parent=model_map[self.parent_address], name=self.name)
        super().populate(model, model_map)
        return model


class DNSServiceDTO(ServiceDTO):
    """DTO for DNSService"""
    type: Literal["dns-service"] = "dns-service"  # type: ignore[assignment]

    def to_model(self, model_map: Dict[str, Any]) -> DNSService:
        """Create and populate a DNSService from this DTO"""
        model = DNSService(parent=model_map[self.parent_address], name=self.name)
        super().populate(model, model_map)
        return model


class NodeComponentDTO(EntityDTO):
    """DTO for node component fields and population"""
    name: NameType
    address: SystemAddressType
    status: Status
    parent_address: SystemAddressType

    def populate(self, model: NodeComponent, model_map: Dict[str, Any]) -> None:
        """Populate a node component model from this DTO"""
        # Tag is taken from the system address, as the name may have been changed after tag was set
        segment = Addresses.parse_system_address(self.address).segments[-1]
        if not isinstance(segment.address, EntityTag) or segment.segment_type != model.concept_name:
            raise ValueError(f"Bad {model.concept_name} address '{self.address}'")
        model.tag = segment.address
        model_map[self.address] = model
        model.status = self.status
        model.entity.add_component(model)


class SoftwareDTO(NodeComponentDTO):
    """DTO for Software"""
    type: Literal["sw"] = "sw"
    components: List["SoftwareComponentDTO"]
    permissions: List[MobilePermissions] = []

    def to_model(self, model_map: Dict[str, Any]) -> Software:
        """Create and populate a Software from this DTO"""
        model = Software(entity=model_map[self.parent_address], name=self.name)
        super().populate(model, model_map)
        for component_dto in self.components:
            model.components[component_dto.key] = SoftwareComponent(
                name=component_dto.name,
                version=component_dto.version
            )
        model.permissions = {p.value for p in self.permissions}
        return model


class SoftwareComponentDTO(BaseDTO):
    """DTO for SoftwareComponent"""
    key: ComponentNameType
    name: ComponentNameType
    version: str = Field("", max_length=200)


class CookieDTO(NodeComponentDTO):
    """DTO for Cookies"""
    type: Literal["cookies"] = "cookies"
    cookies: Dict[NameType, "CookieDataDTO"]

    def to_model(self, model_map: Dict[str, Any]) -> Cookies:
        """Create and populate a Cookies from this DTO"""
        model = Cookies(entity=model_map[self.parent_address], name=self.name)
        super().populate(model, model_map)
        for key, cookie_dto in self.cookies.items():
            model.cookies[key] = CookieData(
                domain=cookie_dto.domain,
                path=cookie_dto.path,
                explanation=cookie_dto.explanation
            )
        return model


class CookieDataDTO(BaseDTO):
    """DTO for CookieData"""
    domain: str = Field(..., min_length=1, max_length=100)
    path: str = Field(..., min_length=1, max_length=200)
    explanation: DescriptionType


class ConnectionDTO(BaseDTO):
    """DTO for Connection"""
    type: Literal["connection"] = "connection"
    name: NameType
    long_name: LongNameType
    address: SystemAddressType
    source_address: SystemAddressType
    target_address: SystemAddressType
    con_type: ConnectionType
    status: Status

    def to_model(self, model_map: Dict[str, Any]) -> Connection:
        """Create a Connection from this DTO"""
        connection = Connection(
            source=model_map[self.source_address],
            target=model_map[self.target_address]
        )
        connection.source.get_parent_host().connections.append(connection)
        connection.target.get_parent_host().connections.append(connection)

        connection.status = self.status
        connection.con_type = self.con_type

        model_map[self.address] = connection
        return connection


class NetworkDTO(BaseDTO):
    """DTO for Networks"""
    type: Literal["network"] = "network"
    name: NameType
    address: NetworkAddressType
    # No mask means that the network covers all addresses. A single mask is stored as a plain string for
    # backward compatibility with older statement files, multiple masks (e.g. IPv4 + IPv6) as a list
    ip_mask: Optional[Union[IPvAnyNetwork, List[IPvAnyNetwork]]] = None
    parent_address: Optional[SystemAddressType] = None

    def ip_masks(self) -> List[IPxNetwork]:
        """Get the ip_mask field normalized to a list, regardless of stored shape"""
        if self.ip_mask is None:
            return []
        if isinstance(self.ip_mask, list):
            return list(self.ip_mask)
        return [self.ip_mask]

    @model_validator(mode="before")
    @classmethod
    def convert_legacy_address(cls, data: Any) -> Any:
        """Convert legacy network records"""
        if not isinstance(data, dict):
            return data
        address, name = data.get("address"), data.get("name")
        if not isinstance(address, str) or not isinstance(name, str):
            return data
        if address == get_network_address(name):
            return data
        ip_mask = address.removeprefix(NETWORK_ADDRESS_PREFIX)
        try:
            ipaddress.ip_network(ip_mask)
        except ValueError:
            return data # Not a legacy address
        # Change legacy name local to default
        if name == "local":
            name = "default"
        return data | {
            "address": get_network_address(name),
            'name': name,  # match name
            "ip_mask": data.get("ip_mask") or ip_mask
        }

    @model_validator(mode="after")
    def validate_address(self) -> "NetworkDTO":
        """Check that the address matches the name, networks are identified by their name"""
        # Address format can be either 'network=name' or just 'name', latter being legacy
        address = self.address.removeprefix(NETWORK_ADDRESS_PREFIX)
        if address != self.name:
            raise ValueError(f"Network address must match name '{self.name}'")
        return self

    def to_model(self, model_map: Dict[str, Any]) -> Network:
        """Create a Network from this DTO. Network nodes refer to it by name"""
        network = Network(name=self.name)
        network.ip_network = self.ip_masks()
        model_map[self.address] = network
        if self.parent_address is not None:
            # Legacy format, the network belongs to the IoTSystem
            if isinstance(parent := model_map.get(self.parent_address), IoTSystem):
                parent.networks = [n for n in parent.networks if n != network] + [network]
        return network


UnionDTO = Annotated[
    Union[
        IoTSystemDTO,
        HostDTO,
        ServiceDTO,
        DHCPServiceDTO,
        DNSServiceDTO,
        SoftwareDTO,
        CookieDTO,
        ConnectionDTO,
        NetworkDTO
    ],
    Field(discriminator="type")
]
NODE_ADAPTER: TypeAdapter[UnionDTO] = TypeAdapter(UnionDTO)
