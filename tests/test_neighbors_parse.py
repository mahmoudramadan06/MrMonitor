from agent.collectors.neighbors_parse import norm_mac, parse_arp_a, parse_proc_arp

PROC = """IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         AA:BB:CC:00:11:22     *        eth0
192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.1.20     0x1         0x2         01:00:5e:00:00:fb     *        eth0
bad              0x1         0x2         aa:bb:cc:00:11:33     *        eth0
"""
WIN = """Interface: 192.168.1.5 --- 0x4
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-00-11-22     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""


def test_proc_arp():
    assert parse_proc_arp(PROC) == [{"ip": "192.168.1.1", "mac": "aa:bb:cc:00:11:22", "iface": "eth0"}]


def test_windows_arp():
    assert parse_arp_a(WIN) == [{"ip": "192.168.1.1", "mac": "aa:bb:cc:00:11:22", "iface": ""}]


def test_norm_mac():
    assert norm_mac("AA-BB-CC-00-11-22") == "aa:bb:cc:00:11:22"
    for bad in (None, "", "zz", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01"):
        assert norm_mac(bad) is None


def test_adapter_neighbors_runs_here():
    from agent.adapters import build_adapter
    r = build_adapter().neighbors()
    assert r.status in ("ok", "unsupported", "error")
    if r.status == "ok":
        assert isinstance(r.data["neighbors"], list) and isinstance(r.data["self_macs"], list)


def test_mixed_separators_and_unicode_digits_rejected():
    from agent.collectors.neighbors_parse import norm_mac, parse_arp_a
    assert norm_mac("aa:bb-cc:dd:ee:ff") is None
    assert norm_mac("aa-bb-cc-dd-ee-02") == "aa:bb:cc:dd:ee:02"
    assert norm_mac("aa:bb:cc:dd:ee:02") == "aa:bb:cc:dd:ee:02"
    assert parse_arp_a("  \u0661\u0662\u0663.1.1.1  aa-bb-cc-dd-ee-02  dynamic") == []


def test_cap_stops_early():
    from agent.collectors.neighbors_parse import MAX_ENTRIES, parse_arp_a
    text = "\n".join(f"10.0.{i // 250}.{i % 250 + 1}  aa-bb-cc-dd-{i // 256:02x}-{i % 256:02x}  dynamic" for i in range(1000))
    assert len(parse_arp_a(text)) == MAX_ENTRIES
