from typing import cast

import pytest

from toolsaf.builder_backend import SystemBackend, HostBackend, ServiceBackend, SoftwareBackend
from toolsaf.common.address import IPAddress
from toolsaf.core.serializer.model_serializer import SystemSerializer
from toolsaf.main import TLS, HTTP, TCP, ARP, IP, UDP
from toolsaf.common.android import LOCATION, NETWORK
from toolsaf.common.basics import ConnectionType, ExternalActivity, HostType, Status


def test_self_changed():
    sb = SystemBackend(name="Test System")
    assert len(sb._changes) == 0

    sb.self_changed()
    assert len(sb._changes) == 2
    assert sb.system.networks[0] in sb._changes
    assert sb.system in sb._changes

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 2
    for entry in serialized:
        match entry:
            case {"type": "system"}:
                assert entry["name"] == "Test System"
                assert entry["address"] == ""
            case {"type": "network"}:
                assert entry["name"] == "default"
                assert entry["address"] == "network=default"
                assert entry["ip_mask"] == "192.168.0.0/16"
            case _:
                pytest.fail("Unexpected entry in serialized changes")


def test_add_hosts():
    sb = SystemBackend()
    entities = [
        sb.device("Test Device").entity,
        sb.backend("Test Backend").entity,
        sb.mobile("Test Mobile").entity,
        sb.browser("Test Browser").entity,
        sb.infra("Test Infra").entity,
        sb.any("Test Any Host").entity
    ]

    assert len(sb._changes) == len(entities)
    for entity in entities:
        assert entity in sb._changes

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == len(entities)
    assert {
        "address": "Test_Device",
        "addresses": ["Test_Device"],
        "any_host": False,
        "description": "Internet Of Things device",
        "external_activity": 1,
        "host_type": HostType.DEVICE,
        "ignore_name_requests": [],
        "long_name": "Test Device",
        "match_priority": 10,
        "name": "Test Device",
        "parent_address": "",
        "status": "Expected",
        "type": "host",
    } in serialized


def test_add_host_with_serve_and_dns():
    sb = SystemBackend()
    host = sb.device("Test Device")
    sb._changes = {}

    host.serve(TLS, HTTP).dns("example.com", "example.org")
    assert len(sb._changes) == 3
    assert host.entity in sb._changes               # DNS names added
    assert host.entity.children[0] in sb._changes   # TLS and HTTP service added
    assert host.entity.children[1] in sb._changes

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 3
    for entry in serialized:
        match entry:
            case {"type": "host"}:
                assert entry["address"] == "Test_Device"
                assert "example.org|name" in entry["addresses"]
                assert "example.com|name" in entry["addresses"]
                assert "Test_Device" in entry["addresses"]

            case {"type": "service", "name": "TLS:443"}:
                assert entry["address"] == "Test_Device/tcp:443"

            case {"type": "service", "name": "HTTP:80"}:
                assert entry["address"] == "Test_Device/tcp:80"

            case _:
                pytest.fail("Unexpected entry in serialized changes")


def test_add_connection():
    sb = SystemBackend()
    dev1 = sb.device("Test Device 1")
    dev2 = sb.device("Test Device 2")
    sb._changes = {}

    con = dev1 >> dev2 / TCP(123)
    assert len(sb._changes) == 2
    assert con.connection in sb._changes            # Connection added
    assert dev2.entity.children[0] in sb._changes   # TCP service added

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 2
    for entry in serialized:
        match entry:
            case {"type": "connection"}:
                assert entry["name"] == "TCP:123"
                assert entry["source_address"] == "Test_Device_1"
                assert entry["target_address"] == "Test_Device_2/tcp:123"
                assert entry["address"] == "source=Test_Device_1&target=Test_Device_2/tcp:123"

            case {"type": "service"}:
                assert entry["name"] == "TCP:123"
                assert entry["address"] == "Test_Device_2/tcp:123"
                assert entry["parent_address"] == "Test_Device_2"

            case _:
                pytest.fail("Unexpected entry in serialized changes")


def test_modify_system_network():
    sb = SystemBackend()
    network = sb.network(ip_mask="10.42.0.0/16").network

    assert len(sb._changes) == 1
    assert network in sb._changes

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 1
    # mask() replaces the default network's IPv4 mask (192.168.0.0/16) with the new one
    assert serialized[0] == {
        "type": "network",
        "name": "default",
        "address": "network=default",
        "ip_mask": "10.42.0.0/16"
    }


def test_add_non_local_network():
    sb = SystemBackend()
    network = sb.network("Subnet", ip_mask="10.42.0.0/16").network

    assert len(sb._changes) == 1
    assert network in sb._changes

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 1
    assert serialized[0] == {
        "type": "network",
        "name": "Subnet",
        "address": "network=Subnet",
        "ip_mask": "10.42.0.0/16"
    }


def test_set_node_networks():
    sb = SystemBackend()
    subnet = sb.network("Subnet", ip_mask="10.42.0.0/16")
    device = sb.device("Test Device")
    sb._changes = {}

    device.in_networks(subnet)
    assert sb._changes.keys() == {device.entity}

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 1
    assert serialized[0]["type"] == "host"
    assert serialized[0]["networks"] == ["Subnet"]


def test_add_mobile_permissions():
    sb = SystemBackend()
    mobile = sb.mobile("Test Mobile")
    sb._changes = {}

    mobile.set_permissions(NETWORK, LOCATION)
    assert len(sb._changes) == 1
    assert mobile.entity.components[0] in sb._changes # Software modified

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 1
    assert serialized[0]["type"] == "sw"
    assert NETWORK.value in serialized[0]["permissions"]
    assert LOCATION.value in serialized[0]["permissions"]
    assert serialized[0]["address"] == "Test_Mobile&software=Test_Mobile_SW"
    assert serialized[0]["parent_address"] == "Test_Mobile"


def test_add_arp_to_host():
    sb = SystemBackend()
    dev = sb.device("Test Device")
    sb._changes = {}

    arp = dev / ARP
    assert len(sb._changes) == 4
    assert arp.entity in sb._changes                # ARP service added
    assert dev.entity.connections[0] in sb._changes # Connection from device ARP service to broadcast ARP service

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 4

    for entry in serialized:
        match entry:
            case {"type": "host"}:
                assert entry["address"] == "ff_ff_ff_ff_ff_ff"
                assert entry["name"] == "ff:ff:ff:ff:ff:ff"
                assert entry["parent_address"] == ""

            case {"type": "connection"}:
                assert entry["name"] == "ARP"
                assert entry["source_address"] == "Test_Device/arp"
                assert entry["target_address"] == "ff_ff_ff_ff_ff_ff/arp"
                assert entry["address"] == "source=Test_Device/arp&target=ff_ff_ff_ff_ff_ff/arp"

            case {"type": "service", "address": "ff_ff_ff_ff_ff_ff/arp"}:
                assert entry["name"] == "ARP"
                assert entry["parent_address"] == "ff_ff_ff_ff_ff_ff"

            case {"type": "service", "address": "Test_Device/arp"}:
                assert entry["name"] == "ARP"
                assert entry["parent_address"] == "Test_Device"

            case _:
                pytest.fail("Unexpected entry in serialized changes")


def test_add_connection_with_udp_port_range():
    sb = SystemBackend()
    dev1 = sb.device("Test Device 1")
    dev2 = sb.device("Test Device 2")
    sb._changes = {}

    con = dev1 >> dev2 / UDP().port_range(1000, 2000)
    assert len(sb._changes) == 2
    assert con.connection in sb._changes            # Connection added
    assert dev2.entity.children[0] in sb._changes   # UDP service added

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 2
    for entry in serialized:
        match entry:
            case {"type": "connection"}:
                assert entry["name"] == "UDP:1000-2000"
                assert entry["source_address"] == "Test_Device_1"
                assert entry["target_address"] == "Test_Device_2/udp:1000"
                assert entry["address"] == "source=Test_Device_1&target=Test_Device_2/udp:1000"

            case {"type": "service"}:
                assert entry["name"] == "UDP:1000-2000"
                assert entry["address"] == "Test_Device_2/udp:1000"
                assert entry["parent_address"] == "Test_Device_2"
                assert entry["port_range"] =="1000-2000"

            case _:
                pytest.fail("Unexpected entry in serialized changes")


def test_add_udp_broadcast():
    sb = SystemBackend()
    broadcast = sb.any("Broadcast")
    mob = sb.mobile("Test Mobile")
    sb._changes = {}

    con = mob >> broadcast / UDP(port=1234).broadcast()
    assert len(sb._changes) == 2
    assert con.connection in sb._changes
    assert broadcast.entity.children[0] in sb._changes  # Service added

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 2
    for entry in serialized:
        match entry:
            case {"type": "connection"}:
                assert entry["name"] == "UDP:1234 255.255.255.255"
                assert entry["source_address"] == "Test_Mobile"
                assert entry["target_address"] == "Broadcast/udp:1234"
                assert entry["address"] == "source=Test_Mobile&target=Broadcast/udp:1234"

            case {"type": "service"}:
                assert entry["address"] == "Broadcast/udp:1234"
                assert entry["parent_address"] == "Broadcast"
                assert entry["multicast_target"] == "255.255.255.255"

            case _:
                pytest.fail("Unexpected entry in serialized changes")


def test_add_ip_multicast():
    sb = SystemBackend()
    mob = sb.mobile("Test Mobile")
    any_host = sb.any("Any Host")
    sb._changes = {}

    igmp = any_host / IP(protocol=2).multicast("230.0.0.1")
    con = mob >> igmp
    assert len(sb._changes) == 2
    assert igmp.entity in sb._changes
    assert con.connection in sb._changes

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 2
    for entry in serialized:
        match entry:
            case {"type": "connection"}:
                assert entry["name"] == "IP:2 230.0.0.1"
                assert entry["source_address"] == "Test_Mobile"
                assert entry["target_address"] == "Any_Host/ip:2"
                assert entry["address"] == "source=Test_Mobile&target=Any_Host/ip:2"

            case {"type": "service"}:
                assert entry["name"] == "IP:2 230.0.0.1"
                assert entry["address"] == "Any_Host/ip:2"
                assert entry["parent_address"] == "Any_Host"
                assert entry["protocol"] == "" # This IP(protocol=2) is not reflected here, just pointing that out

            case _:
                pytest.fail("Unexpected entry in serialized changes")


def test_add_udp_multicast():
    sb = SystemBackend()
    any_host = sb.any("Any Host")
    mob = sb.mobile("Test Mobile")
    sb._changes = {}

    mdns = (any_host / UDP(port=1234).multicast("224.0.0.251")).name("mDNS")
    con = mob >> mdns
    assert len(sb._changes) == 2
    assert mdns.entity in sb._changes
    assert con.connection in sb._changes

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 2
    for entry in serialized:
        match entry:
            case {"type": "connection"}:
                assert entry["name"] == "mDNS"
                assert entry["source_address"] == "Test_Mobile"
                assert entry["target_address"] == "Any_Host/udp:1234"
                assert entry["address"] == "source=Test_Mobile&target=Any_Host/udp:1234"

            case {"type": "service"}:
                assert entry["name"] == "mDNS"
                assert entry["address"] == "Any_Host/udp:1234"
                assert entry["parent_address"] == "Any_Host"
                assert entry["multicast_target"] == "224.0.0.251"

            case _:
                pytest.fail("Unexpected entry in serialized changes")


def test_add_sbom():
    sb = SystemBackend()
    dev = sb.device("Test Device")
    sb._changes = {}

    dev.software().sbom(["sw1", "sw2"])
    assert len(sb._changes) == 1
    assert dev.entity.components[0] in sb._changes  # Software modified

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 1
    assert serialized[0]["type"] == "sw"
    assert {
        "key": "sw1",
        "name": "sw1",
        "version": "",
    } in serialized[0]["components"]
    assert {
        "key": "sw2",
        "name": "sw2",
        "version": "",
    } in serialized[0]["components"]
    assert serialized[0]["address"] == "Test_Device&software=Test_Device_SW"
    assert serialized[0]["parent_address"] == "Test_Device"


def test_add_ignore_rules():
    sb = SystemBackend()
    sb._changes = {}
    sb.ignore(file_type="testssl").properties(
        "testssl:cert_expirationStatus <hostCert#1>"
    ).because("Testing")

    assert len(sb._changes) == 1
    assert sb.system in sb._changes

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 1
    assert serialized[0]["type"] == "system"
    assert serialized[0]["address"] == ""
    assert serialized[0]["ignore_rules"] == {
        "rules": {
            "testssl": [{
                "at": [],
                "explanation": "Testing",
                "properties": ["testssl:cert_expirationStatus <hostCert#1>"],
            }]
        }
    }


def test_add_ignore_name_request():
    sb = SystemBackend()
    dev = sb.device("Test Device")
    sb._changes = {}

    dev.ignore_name_requests("example.com", "example.org")
    assert len(sb._changes) == 1
    assert dev.entity in sb._changes

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 1
    assert serialized[0]["type"] == "host"
    assert serialized[0]["address"] == "Test_Device"
    assert "example.com" in serialized[0]["ignore_name_requests"]
    assert "example.org" in serialized[0]["ignore_name_requests"]


def test_add_ip_address():
    sb = SystemBackend()
    dev = sb.device("Test Device")
    sb._changes = {}

    dev.ip("10.42.1.1")
    assert len(sb._changes) == 1
    assert dev.entity in sb._changes

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 1
    assert serialized[0]["type"] == "host"
    assert serialized[0]["address"] == "Test_Device"
    assert "10.42.1.1" in serialized[0]["addresses"]


def test_add_hw_address():
    sb = SystemBackend()
    dev = sb.device("Test Device")
    sb._changes = {}

    dev.hw("aa:bb:cc:dd:ee:ff")
    assert len(sb._changes) == 1
    assert dev.entity in sb._changes

    serialized = sb.serialize_statement_changes()
    assert len(serialized) == 1
    assert serialized[0]["type"] == "host"
    assert serialized[0]["address"] == "Test_Device"
    assert "aa:bb:cc:dd:ee:ff|hw" in serialized[0]["addresses"]


def test_add_online_resource():
    sb = SystemBackend()
    sb.online_resource("privacy-policy", url="example.com", keywords=["privacy", "policy"])
    assert len(sb._changes) == 1
    assert sb.system in sb._changes

    # TODO: Add serialization test when online resource serialization is supported


def test_automatic_numbering_renames_host():
    sb = SystemBackend()
    first = sb.device()
    sb._changes = {}

    second = sb.device()  # first host renamed 'Device' -> 'Device 1'
    assert first.entity.name == "Device 1"
    assert sb._changes.keys() == {first.entity, second.entity}

    serialized = sb.serialize_statement_changes()
    assert {(e["name"], e["address"]) for e in serialized} == {("Device 1", "Device"), ("Device 2", "Device_2")}

    sb.device()  # no renaming this time
    assert sb._changes.keys() == {sb.hosts_by_name["Device 3"].entity}


def test_set_name():
    sb = SystemBackend()
    host = sb.device("Test Device")
    service = host / HTTP
    sb._changes = {}

    host.name("Renamed Device")
    service.name("Web UI")
    assert sb._changes.keys() == {host.entity, service.entity}

    serialized = sb.serialize_statement_changes()
    assert {(e["name"], e["address"]) for e in serialized} == {
        ("Renamed Device", "Test_Device"), ("Web UI", "Test_Device/tcp:80")}


def test_changes_ordered_parents_first():
    sb = SystemBackend()
    sb.self_changed()
    device = sb.device("Device")
    backend = sb.backend("Backend").serve(TLS)
    device >> backend / TLS
    device.software("FW")
    sb.network("VPN", ip_mask="10.0.0.0/8")

    serialized = sb.serialize_statement_changes()
    assert [(e["type"], e["address"]) for e in serialized] == [
        ("network", "network=VPN"),
        ("network", "network=default"),
        ("system", ""),
        ("host", "Backend"),
        ("host", "Device"),
        ("service", "Backend/tcp:443"),
        ("sw", "Device&software=FW"),
        ("connection", "source=Device&target=Backend/tcp:443"),
    ]


def _changed(sb: SystemBackend) -> list:
    return [(e["type"], e["address"]) for e in sb.serialize_statement_changes()]


def test_set_node_values():
    sb = SystemBackend()
    device = sb.device("Device")
    web = device / HTTP
    c = device >> sb.backend("Cloud") / HTTP
    sb.serialize_statement_changes()

    device.describe("A device")
    assert _changed(sb) == [("host", "Device")]
    device.external_activity(ExternalActivity.OPEN)  # also for services
    assert _changed(sb) == [("host", "Device"), ("service", "Device/tcp:80")]
    web.type(ConnectionType.ENCRYPTED)
    assert _changed(sb) == [("service", "Device/tcp:80")]
    c.logical_only()
    assert _changed(sb) == [("connection", "source=Device&target=Cloud/tcp:80")]
    sb.tag("new-tag")
    assert _changed(sb) == [("system", "")]


def test_cookies():
    sb = SystemBackend()
    browser = sb.browser("Browser")
    sb.serialize_statement_changes()
    cookies = browser.cookies()
    assert _changed(sb) == [("cookies", "Browser&cookies=Cookies")]
    cookies.set({"session": ("example.com", "/", "Session")})
    assert _changed(sb) == [("cookies", "Browser&cookies=Cookies")]
    browser.cookies()  # existing cookies, no changes
    assert _changed(sb) == []


def _load(sb: SystemBackend) -> SystemBackend:
    s = SystemSerializer()
    s.deserialize_list(s.serialize(sb.system))
    loaded = SystemBackend.from_entity(s.model_map[""])
    assert _changed(loaded) == []  # no changes by loading
    return loaded


def test_changes_in_loaded():
    sb = SystemBackend()
    sb.tag("test-tag")
    sb.backend("Cloud") / HTTP
    sb.device("Device").software("FW")
    sb.browser("Browser").cookies().set({"session": ("example.com", "/", "Session")})
    sb.system.get_endpoint(IPAddress.new("192.168.4.4"))  # unexpected host
    sb = _load(sb)

    cast(SoftwareBackend, sb.get_backend("Device&software=FW")).sbom(["libc"])
    assert _changed(sb) == [("sw", "Device&software=FW")]

    # connection makes the unexpected source expected
    unexpected = cast(HostBackend, sb.get_backend("192.168.4.4"))
    unexpected >> cast(ServiceBackend, sb.get_backend("Cloud/tcp:80"))
    assert unexpected.entity.status == Status.EXPECTED
    assert _changed(sb) == [("host", "192.168.4.4"), ("connection", "source=192.168.4.4&target=Cloud/tcp:80")]


def test_automatic_numbering_renames_dependents():
    sb = SystemBackend()
    first = sb.device()
    first >> sb.backend("Cloud") / HTTP
    first / TLS
    sb.serialize_statement_changes()

    sb.device()  # 'Device' -> 'Device 1', long names of services and connections change
    assert [(e["type"], e["address"], e["long_name"]) for e in sb.serialize_statement_changes()] == [
        ("host", "Device", "Device 1"),
        ("host", "Device_2", "Device 2"),
        ("service", "Device/tcp:443", "Device 1 TLS:443"),
        ("connection", "source=Device&target=Cloud/tcp:80", "Device 1 => Cloud HTTP:80"),
    ]
