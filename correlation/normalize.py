"""Chuyển alert gốc trong Elasticsearch thành Alert chung.

Hai nhánh ghi alert theo hai kiểu khác nhau:

  Snort: một gói tin, có sẵn attacker_ip / target_ip (shipper đã chuẩn hóa).
  ML:    một flow hoặc một cửa sổ 60 s, chỉ có src_ip / dst_ip. Nếu src_ip là
         Victim (Victim đang trả lời Hacker) thì phải đảo chiều.

Sau bước này, hai loại alert giống hệt nhau về dạng và đem so được với nhau.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
from typing import Any, Iterable

from models import Alert, parse_time

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


# ---------------------------------------------------------------------------
# Tiện ích IP
# ---------------------------------------------------------------------------

def parse_networks(cidrs: Iterable[str]) -> list[Network]:
    """["192.168.189.138/32", ...] -> danh sách mạng."""
    return [ipaddress.ip_network(cidr, strict=False) for cidr in cidrs]


def ip_in(ip: str | None, networks: list[Network]) -> bool:
    """IP có thuộc một trong các mạng không? IP rỗng hoặc sai định dạng -> False."""
    if not ip:
        return False
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in networks)


def is_real_host(ip: str | None) -> bool:
    """IP có phải một máy thật (có thể là kẻ tấn công) không?

    False với địa chỉ gửi cho nhiều máy hoặc không phải máy cụ thể:
      * multicast 224.0.0.0/4  (vd mDNS 224.0.0.251, IGMP 224.0.0.22)
      * broadcast 255.255.255.255 (vd DHCP)
      * 0.0.0.0 (máy chưa có IP, vd DHCP discover)
      * loopback 127.0.0.0/8
    """
    if not ip:
        return False
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if address.is_multicast or address.is_unspecified or address.is_loopback:
        return False
    if address == ipaddress.ip_address("255.255.255.255"):
        return False
    return True


# ---------------------------------------------------------------------------
# Snort
# ---------------------------------------------------------------------------

def from_snort(doc_id: str, doc: dict[str, Any]) -> Alert:
    """Alert Snort -> Alert. Snort báo theo từng gói, nên start = end."""
    when = parse_time(doc["@timestamp"])

    gid, sid = doc.get("gid"), doc.get("sid")
    rule = f"{gid}:{sid}" if gid is not None and sid is not None else None

    return Alert(
        source="snort",
        alert_id=doc_id,
        attacker_ip=doc.get("attacker_ip") or doc["src_ip"],
        target_ip=doc.get("target_ip") or doc["dst_ip"],
        start=when,
        end=when,
        category=doc.get("category"),
        detector=rule,
        message=doc.get("msg"),
    )


# ---------------------------------------------------------------------------
# ML
# ---------------------------------------------------------------------------

def from_ml(
    doc_id: str,
    doc: dict[str, Any],
    home_net: list[Network],
    time_shift: dt.timedelta = dt.timedelta(0),
) -> Alert:
    """Alert ML (flow hoặc cửa sổ 60 s) -> Alert.

    time_shift chỉ dùng để thử nghiệm khi nhánh ML còn lỗi lệch múi giờ.
    """
    start = parse_time(doc["flow_start_time"]) + time_shift
    if doc.get("flow_end_time"):
        end = parse_time(doc["flow_end_time"]) + time_shift
    else:
        end = start

    attacker = doc["src_ip"]
    target = doc.get("dst_ip") or ""

    # Đảo chiều: nguồn là tài sản nội bộ, đích là một MÁY bên ngoài
    # (vd Victim trả lời Hacker) -> máy bên ngoài mới là attacker.
    # Không đảo khi đích là multicast/broadcast (vd Victim gửi mDNS tới 224.0.0.251):
    # đó không phải một máy nên không thể là kẻ tấn công.
    swapped = (
        ip_in(attacker, home_net)
        and not ip_in(target, home_net)
        and is_real_host(target)
    )
    if swapped:
        attacker, target = target, attacker

    return Alert(
        source="ml",
        alert_id=doc_id,
        attacker_ip=attacker,
        target_ip=target,
        start=start,
        end=max(start, end),
        category=doc.get("category"),
        detector=doc.get("detector"),
        score=doc.get("anomaly_score"),
        swapped=swapped,
    )
