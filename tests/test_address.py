from typing import Optional
from ipaddress import IPv4Network, IPv6Network
from toolsaf.common.address import (
    Addresses, DNSName, EndpointAddress, EntityTag, HWAddress, HWAddresses, PseudoAddress,
    IPAddress, IPAddresses, Network, Protocol, AddressSequence, AddressSegment, AnyAddress
)
from toolsaf.common.traffic import Protocol
from toolsaf.main import HTTP, TCP, BLEAdvertisement
from tests.test_model import Setup


def test_hw_address():
    ad = HWAddress("00:11:22:33:44:55")
    assert f"{ad}" == "00:11:22:33:44:55"
    assert ad.get_parseable_value() == "00:11:22:33:44:55|hw"
    assert ad.is_null() is False
    assert ad.is_global() is False
    assert ad == HWAddress.new("00:11:22:33:44:55")
    assert ad == HWAddress.new("0:11:22:33:44:55")

    assert HWAddresses.NULL == HWAddress.new("00:00:00:00:00:00")
    assert HWAddresses.NULL.is_null() is True


def test_ip_address():
    ad = IPAddress.new("1.2.3.4")
    assert f"{ad}" == "1.2.3.4"
    assert ad.get_parseable_value() == "1.2.3.4"
    assert ad.is_null() is False
    assert ad.is_global() is True

    assert IPAddress.new("0.0.0.0") == IPAddresses.NULL
    assert IPAddresses.NULL.is_null() is True
    assert IPAddresses.NULL.is_global() is False

    assert IPAddress.new("192.168.1.1").is_global() is False

    # IPv6 unspecified address is also null, e.g. DHCPv6 Solicit / Duplicate Address Detection source
    assert IPAddress.new("::") == IPAddresses.NULL_V6
    assert IPAddresses.NULL_V6.is_null() is True
    assert IPAddress.new("::1").is_null() is False  # loopback, not unspecified


def test_dns_name():
    ad = DNSName("www.example.com")
    assert f"{ad}" == "www.example.com"
    assert ad.get_parseable_value() == "www.example.com|name"
    assert ad.is_null() is False
    assert ad.is_global() is True
    assert ad == DNSName("www.example.com")
    assert ad != DNSName("www.example.org")


def test_pseudo_address():
    assert Addresses.BLE_Ad == PseudoAddress("BLE_Ad", address_type="hw")
    assert Addresses.BLE_Ad.get_parseable_value() == "BLE_Ad|hw"
    assert Addresses.ANY == PseudoAddress("*")
    assert Addresses.ANY.get_parseable_value() == "*"


def test_endpoint_address():
    ad = EndpointAddress.ip("1.2.3.4", Protocol.UDP, 1234)
    assert f"{ad}" == "1.2.3.4/udp:1234"
    assert ad.get_parseable_value() == "1.2.3.4/udp:1234"
    assert ad.get_host() == IPAddress.new("1.2.3.4")
    assert ad.protocol == Protocol.UDP
    assert ad.port == 1234

    ad = EndpointAddress.hw("0:1:2:3:4:5", Protocol.UDP, 1234)
    assert f"{ad}" == "00:01:02:03:04:05/udp:1234"
    assert ad.get_parseable_value() == "00:01:02:03:04:05|hw/udp:1234"


def test_parse_address():
    a = Addresses.parse_address("1.2.3.4")
    assert isinstance(a, IPAddress)
    assert f"{a}" == "1.2.3.4"

    # IPv6 addresses often start with a hex letter (a-f), not a digit - must still parse as IPAddress,
    # not be mistaken for an EntityTag
    a = Addresses.parse_address("ff02::1")
    assert isinstance(a, IPAddress)
    assert f"{a}" == "ff02::1"

    a = Addresses.parse_address("fe80::1")
    assert isinstance(a, IPAddress)
    assert f"{a}" == "fe80::1"

    a = Addresses.parse_address("2001:db8::1")
    assert isinstance(a, IPAddress)
    assert f"{a}" == "2001:db8::1"

    a = Addresses.parse_address("MyDevice")
    assert isinstance(a, EntityTag)
    assert f"{a}" == "MyDevice"

    a = Addresses.parse_address("www.example.com|name")
    assert isinstance(a, DNSName)
    assert f"{a}" == "www.example.com"

    a = Addresses.parse_address("1:2:3:4:5:6|hw")
    assert isinstance(a, HWAddress)
    assert f"{a}" == "01:02:03:04:05:06"

    a = Addresses.parse_address("BLE_Ad|hw")
    assert a is Addresses.BLE_Ad


def test_parse_endpoint_address():
    a = Addresses.parse_endpoint("1.2.3.4/udp:1234")
    assert isinstance(a, EndpointAddress)
    assert f"{a}" == "1.2.3.4/udp:1234"
    assert a.get_host() == IPAddress.new("1.2.3.4")
    assert a.protocol == Protocol.UDP
    assert a.port == 1234

    a = Addresses.parse_endpoint("1:2:3:4:5:6|hw/HTTP")
    assert f"{a}" == "01:02:03:04:05:06/http"
    assert a.get_host() == HWAddress.new("01:02:03:04:05:06")
    assert a.protocol == Protocol.HTTP
    assert a.port == -1

    ad = EndpointAddress(EntityTag.new("xxx"), Protocol.ETHERNET, 35000)
    assert f"{ad}" == "xxx/eth:35000"
    ad2 = Addresses.parse_endpoint(ad.get_parseable_value())
    assert ad == ad2


def test_hw_address_generation():
    ip = IPAddress.new("192.168.0.2")
    hw = HWAddress.from_ip(ip)
    assert hw == HWAddress('40:00:c0:a8:00:02')

    # IPv6 uses a 1-byte prefix (vs. IPv4's 2-byte one) to keep 5 address bytes instead of 4,
    # reducing (not eliminating) collisions between different IPv6 addresses
    hw6 = HWAddress.from_ip(IPAddress.new("2001:db8::100"))
    assert hw6 == HWAddress('42:00:00:00:01:00')

    # addresses differing only within the kept 5 bytes are distinguished
    assert HWAddress.from_ip(IPAddress.new("2001:db8::100")) != HWAddress.from_ip(IPAddress.new("2001:db8::200"))

    # addresses differing only in the discarded high-order bytes (site prefix) still collide
    assert HWAddress.from_ip(IPAddress.new("2001:db8::1")) == HWAddress.from_ip(IPAddress.new("2001:db9::1"))


def test_ip_network_matching():
    nw = Network("net", ip_network=IPv4Network("22.33.0.0/16"))
    assert not nw.is_local(IPAddress.new("22.2.3.4"))
    assert nw.is_local(IPAddress.new("22.33.3.4"))
    assert nw.is_local(IPAddress.new("22.33.33.4"))

    nw = Network("net", ip_network=IPv4Network("0.0.0.0/0"))
    assert nw.is_local(IPAddress.new("22.33.3.4"))
    assert nw.is_local(IPAddress.new("22.2.3.4"))
    assert nw.is_local(IPAddress.new("22.33.3.4"))
    assert nw.is_local(IPAddress.new("22.33.33.4"))


def test_ipv6_network_matching():
    nw = Network("net", ip_network=IPv6Network("2001:db8::/32"))
    assert nw.is_local(IPAddress.new("2001:db8::1"))
    assert not nw.is_local(IPAddress.new("2001:db9::1"))

    # Link-local and Unique Local Addresses are always local, regardless of configured masks
    assert nw.is_local(IPAddress.new("fe80::1"))
    assert nw.is_local(IPAddress.new("fd12:3456:789a::1"))

    # A network without any configured mask still treats link-local/ULA as local
    empty = Network("empty")
    assert empty.is_local(IPAddress.new("fe80::1"))
    assert empty.is_local(IPAddress.new("fc00::1"))
    assert not empty.is_local(IPAddress.new("2001:db8::1"))

    # The unspecified address :: is null, always local, same as 0.0.0.0
    assert empty.is_local(IPAddress.new("::"))


def test_dual_stack_network_matching():
    nw = Network("net", ip_network=IPv4Network("10.0.0.0/16"))
    nw.ip_network.append(IPv6Network("2001:db8::/32"))

    assert nw.is_local(IPAddress.new("10.0.1.2"))
    assert nw.is_local(IPAddress.new("2001:db8::1"))
    assert not nw.is_local(IPAddress.new("10.1.0.0"))
    assert not nw.is_local(IPAddress.new("2001:db9::1"))


def _segment(address: AnyAddress, segment_type: Optional[str]=None) -> AddressSegment:
    return AddressSegment(address, segment_type)


def test_address_sequence():
    addr1 = EntityTag.new("Test1")
    addr2 = EndpointAddress(EntityTag("Test2"), Protocol.TCP, 80)
    seq = AddressSequence.new(addr1, addr2)
    assert seq.segments == (_segment(addr1), _segment(addr2))


def test_address_sequence_get_parseable_value():
    addr1 = _segment(EntityTag.new("Test1"))
    addr2 = _segment(EndpointAddress(EntityTag("Test2"), Protocol.TCP, 80))
    addr3 = _segment(EntityTag("Test_SW"), segment_type="software")

    assert AddressSequence([addr1]).get_parseable_value() == "Test1"
    assert AddressSequence([addr2]).get_parseable_value() == "Test2/tcp:80"
    assert AddressSequence([addr1, addr2, addr3]).get_parseable_value() == "Test1&Test2/tcp:80&software=Test_SW"

    addr2.segment_type = "source"
    addr4 = _segment(EndpointAddress(EntityTag("Test4"), Protocol.UDP, 123), segment_type="target")
    assert AddressSequence([addr2, addr4]).get_parseable_value() == \
        "source=Test2/tcp:80&target=Test4/udp:123"


def test_get_system_address():
    system = Setup().system
    system.system.name = "Test System"
    device = system.device("D")

    # IoTSystem - empty sequence
    assert system.system.get_system_address() == AddressSequence((),)

    # Host
    assert device.entity.get_system_address() == AddressSequence.new(
        EntityTag.new("D")
    )

    # Service
    service = (device / HTTP).entity
    assert service.get_system_address() == AddressSequence.new(
        EntityTag("D"), EndpointAddress(Addresses.ANY, Protocol.TCP, 80)
    )

    # NodeComponent
    software = device.software("SW").get_software()
    assert software.get_system_address() == AddressSequence((
        _segment(EntityTag("D")), _segment(EntityTag("SW"), segment_type="software")
    ))

    # Connection
    backend = system.backend("B")
    connection = (device >> backend / HTTP).connection
    assert connection.get_system_address() == AddressSequence((
        _segment(EntityTag("D"), "source"),
        _segment(EntityTag("B"), "target"), _segment(EndpointAddress(Addresses.ANY, Protocol.TCP, 80)),
    ))

    connection = ((device / HTTP) >> backend / TCP(port=111)).connection
    assert connection.get_system_address() == AddressSequence((
        _segment(EntityTag("D"), "source"), _segment(EndpointAddress(Addresses.ANY, Protocol.TCP, 80)),
        _segment(EntityTag("B"), "target"), _segment(EndpointAddress(Addresses.ANY, Protocol.TCP, 111)),
    ))

    ble_ad = device / BLEAdvertisement(event_type=0x03)
    assert ble_ad.entity.get_system_address() == AddressSequence.new(
        EntityTag("D"), EndpointAddress(Addresses.ANY, Protocol.BLE, 3)
    )

    connection = (backend >> ble_ad).connection
    sa = connection.get_system_address()
    assert sa == AddressSequence((
        _segment(EntityTag("B"), "source"),
        _segment(EntityTag("D"), "target"), _segment(EndpointAddress(Addresses.ANY, Protocol.BLE, 3)),
    ))


def test_parse_system_address():
    assert Addresses.parse_system_address(
        ""
    ) == AddressSequence((), )

    assert Addresses.parse_system_address(
        "1.2.3.4"
    ) == AddressSequence.new(IPAddress.new("1.2.3.4"))

    assert Addresses.parse_system_address(
        "1:2:3:4:5:6|hw"
    ) == AddressSequence.new(HWAddress.new("1:2:3:4:5:6"))

    assert Addresses.parse_system_address(
        "Test_Device"
    ) == AddressSequence.new(EntityTag("Test_Device"))

    assert Addresses.parse_system_address(
        "1.2.3.4/udp:1234"
    ) == AddressSequence.new(EndpointAddress(IPAddress.new("1.2.3.4"), Protocol.UDP, 1234))

    assert Addresses.parse_system_address(
        "Test_Device/tcp:80"
    ) == AddressSequence.new(EndpointAddress(EntityTag("Test_Device"), Protocol.TCP, 80))

    assert Addresses.parse_system_address(
        "ff_ff_ff_ff_ff_ff/arp"
    ) == AddressSequence.new(EndpointAddress(EntityTag("ff_ff_ff_ff_ff_ff"), Protocol.ARP))

    assert Addresses.parse_system_address(
        "Test_Device&software=Test_SW"
    ) == AddressSequence((
        _segment(EntityTag("Test_Device")), _segment(EntityTag("Test_SW"), "software")
    ))

    assert Addresses.parse_system_address(
        "source=Test_Device&target=Test_Device/tcp:80"
    ) == AddressSequence((
        _segment(EntityTag("Test_Device"), "source"), _segment(EndpointAddress(EntityTag("Test_Device"), Protocol.TCP, 80), "target")
    ))

    assert Addresses.parse_system_address(
        "source=Test_Device/udp:123&target=Test_Device"
    ) == AddressSequence((
        _segment(EndpointAddress(EntityTag("Test_Device"), Protocol.UDP, 123), "source"), _segment(EntityTag("Test_Device"), "target")
    ))

    assert Addresses.parse_system_address(
        "source=Test_Device/tcp:80&target=Test_Device/udp:123"
    ) == AddressSequence((
        _segment(EndpointAddress(EntityTag("Test_Device"), Protocol.TCP, 80), "source"),
        _segment(EndpointAddress(EntityTag("Test_Device"), Protocol.UDP, 123), "target")
    ))

    assert Addresses.parse_system_address(
        "source=1.2.3.4&target=Test_Device/tcp:80"
    ) == AddressSequence((
        _segment(IPAddress.new("1.2.3.4"), "source"), _segment(EndpointAddress(EntityTag("Test_Device"), Protocol.TCP, 80), "target")
    ))

    assert Addresses.parse_system_address(
        "source=1.2.3.4/tcp:80&target=01:01:01:01:01:01|hw/tcp:80"
    ) == AddressSequence((
        _segment(EndpointAddress(IPAddress.new("1.2.3.4"), Protocol.TCP, 80), "source"),
        _segment(EndpointAddress(HWAddress.new("01:01:01:01:01:01"), Protocol.TCP, 80), "target")
    ))

    assert Addresses.parse_system_address(
        "Test_Device/tcp:80&software=Test_SW"
    ) == AddressSequence((
        _segment(EndpointAddress(EntityTag("Test_Device"), Protocol.TCP, 80)), _segment(EntityTag("Test_SW"), "software")
    ))

    assert Addresses.parse_system_address(
        "Test/tcp:80&software=VM&VirtualEnv/udp:123"
    ) == AddressSequence((
        _segment(EndpointAddress(EntityTag("Test"), Protocol.TCP, 80)),
        _segment(EntityTag("VM"), "software"),
        _segment(EndpointAddress(EntityTag("VirtualEnv"), Protocol.UDP, 123))
    ))

    assert Addresses.parse_system_address(
        "Test/ble:3"
    ) == AddressSequence((
        _segment(EndpointAddress(EntityTag("Test"), Protocol.BLE, 3)),
    ))

    assert Addresses.parse_system_address(
        'source=Test1&target=Test2/ble:3'
    ) == AddressSequence((
        _segment(EntityTag("Test1"), "source"),
        _segment(EndpointAddress(EntityTag("Test2"), Protocol.BLE, 3), "target")
    ))


def test_system_endpoint_address():
    # Endpoint address with host
    ep = AddressSequence.new(EndpointAddress(EntityTag("Device"), Protocol.TCP, 1234))
    # Endpoint address ANY host, as it is used in services
    ep_any = AddressSequence.new(EntityTag("Device"), EndpointAddress(Addresses.ANY, Protocol.TCP, 1234))
    # Explicit endpoint address for a service
    ep_exp = AddressSequence.new(EntityTag("Device"), EndpointAddress(IPAddresses.BROADCAST, Protocol.TCP, 1234))

    ep_s = ep.get_parseable_value()
    ep_any_s = ep_any.get_parseable_value()
    ep_exp_s = ep_exp.get_parseable_value()
    assert ep_s == "Device/tcp:1234"
    assert ep_any_s == "Device/tcp:1234"
    assert ep_exp_s == "Device&255.255.255.255/tcp:1234"

    ep2 = Addresses.parse_system_address(ep_s)
    ep_any2 = Addresses.parse_system_address(ep_any_s)
    ep_exp2 = Addresses.parse_system_address(ep_exp_s)
    assert ep2 == ep
    assert ep_any2 == ep  # Parses into same as ep!
    assert ep_exp2 == ep_exp2


def test_system_endpoint_address_no_protocol():
    ep = AddressSequence.new(EntityTag("Device"), EndpointAddress(Addresses.ANY, Protocol.ETHERNET))
    ep_str = ep.get_parseable_value()
    assert ep_str == "Device/eth"
    # parsed into one entity tag
    ep2 = Addresses.parse_system_address(ep_str)
    assert [s.address for s in ep2.segments] == [EndpointAddress(EntityTag("Device"), Protocol.ETHERNET)]


def test_get_prioritized():
    ip1, ip2 = IPAddress.new("192.168.0.10"), IPAddress.new("192.168.0.9")
    dns1, dns2 = DNSName("a.example.com"), DNSName("b.example.com")
    # ties resolved by the parseable value, regardless of the order
    assert Addresses.get_prioritized([ip1, ip2]) == ip1
    assert Addresses.get_prioritized([ip2, ip1]) == ip1
    assert Addresses.get_prioritized([dns2, dns1]) == dns1
    # higher priority wins
    assert Addresses.get_prioritized([ip1, dns2, ip2]) == dns2
    assert Addresses.get_prioritized([ip1, EntityTag("Device"), dns1]) == EntityTag("Device")
    assert Addresses.get_prioritized([]) == IPAddresses.NULL
