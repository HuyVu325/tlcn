import datetime as dt
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from config import load_config  # noqa: E402
from engine import correlate, to_document  # noqa: E402
from models import ANOMALY_ONLY, CONFIRMED, SIGNATURE_ONLY, iso, parse_time  # noqa: E402

HACKER, VICTIM, CLIENT = "192.168.189.139", "192.168.189.138", "192.168.189.161"
T0 = dt.datetime(2026, 12, 11, 9, 26, 0, tzinfo=dt.timezone.utc)


def cfg(**over):
    base = load_config(None)
    base.update(over)
    return base


def at(seconds):
    return iso(T0 + dt.timedelta(seconds=seconds))


def snort(doc_id, seconds, attacker=HACKER, target=VICTIM, category="ddos", sid=1000001):
    return doc_id, {"@timestamp": at(seconds), "attacker_ip": attacker, "target_ip": target,
                    "src_ip": attacker, "dst_ip": target, "category": category,
                    "gid": 1, "sid": sid, "msg": f"rule {sid}"}


def ml(doc_id, start, end, src=HACKER, dst=VICTIM, detector="isolation_forest", score=0.6):
    return doc_id, {"flow_start_time": at(start), "flow_end_time": at(end), "src_ip": src,
                    "dst_ip": dst, "detector": detector, "anomaly_score": score}


LATE = T0 + dt.timedelta(hours=1)


def run(snorts, mls, **kw):
    return correlate(snorts, mls, kw.pop("config", cfg()), kw.pop("now", LATE), **kw)


def test_both_branches_same_pair_overlapping_time_is_confirmed():
    incidents, stats = run([snort("s1", 34)], [ml("m1", 30, 50)])
    assert [i.status for i in incidents] == [CONFIRMED]
    assert {a.alert_id for a in incidents[0].alerts} == {"s1", "m1"}


def test_snort_only_and_ml_only():
    incidents, _ = run([snort("s1", 0)], [ml("m1", 0, 60, src=CLIENT)])
    status = {i.attacker_ip: i.status for i in incidents}
    assert status == {HACKER: SIGNATURE_ONLY, CLIENT: ANOMALY_ONLY}


def test_window_alert_from_victim_is_swapped_to_attacker():
    incidents, _ = run([snort("s1", 70)], [ml("w1", 60, 120, src=VICTIM, dst=HACKER,
                                              detector="isolation_forest_window_volume")])
    assert len(incidents) == 1
    assert incidents[0].attacker_ip == HACKER and incidents[0].target_ip == VICTIM
    assert incidents[0].status == CONFIRMED
    assert incidents[0].ml_alerts[0].swapped is True


def test_multicast_target_is_out_of_scope():
    incidents, stats = run([], [ml("m1", 0, 60, src="192.168.189.2", dst="224.0.0.251")])
    assert incidents == [] and stats.out_of_scope == 1


def test_out_of_scope_kept_when_scope_disabled():
    incidents, _ = run([], [ml("m1", 0, 60, src="192.168.189.2", dst="224.0.0.251")],
                       config=cfg(require_target_in_home_net=False))
    assert [i.status for i in incidents] == [ANOMALY_ONLY]


def test_alerts_far_apart_are_separate_incidents():
    incidents, _ = run([snort("s1", 0), snort("s2", 600)], [])
    assert len(incidents) == 2


def test_alerts_within_merge_gap_are_one_incident():
    incidents, _ = run([snort("s1", 0), snort("s2", 50), snort("s3", 100)], [])
    assert len(incidents) == 1 and incidents[0].end - incidents[0].start == dt.timedelta(seconds=100)


def test_incident_is_not_final_before_grace_period():
    now = T0 + dt.timedelta(seconds=60)  # sự kiện ở giây 34, grace 120 s
    incidents, stats = run([snort("s1", 34)], [], now=now)
    assert incidents == [] and stats.still_open == 1
    incidents, _ = run([snort("s1", 34)], [], now=T0 + dt.timedelta(seconds=155))
    assert len(incidents) == 1


def test_late_ml_alert_within_grace_upgrades_to_confirmed():
    # Lúc đầu chỉ có Snort (chưa chốt); alert ML đến trễ nhưng cùng thời điểm sự kiện.
    early, _ = run([snort("s1", 34)], [], now=T0 + dt.timedelta(seconds=90))
    assert early == []
    later, _ = run([snort("s1", 34)], [ml("m1", 30, 50)], now=T0 + dt.timedelta(seconds=200))
    assert [i.status for i in later] == [CONFIRMED]


def test_truncated_incident_at_window_edge_is_skipped():
    incidents, stats = run([snort("s1", 10)], [], window_start=T0)
    assert incidents == [] and stats.truncated == 1


def test_incident_id_is_stable():
    a, _ = run([snort("s1", 0)], [ml("m1", 0, 20)])
    b, _ = run([], [ml("m1", 0, 20)])
    b2, _ = run([snort("s1", 0)], [ml("m1", 0, 20)])
    assert a[0].incident_id == b2[0].incident_id
    assert b[0].incident_id == a[0].incident_id  # cùng cặp IP, cùng thời điểm bắt đầu


def test_document_fields():
    incidents, _ = run([snort("s1", 34, category="ddos")], [ml("m1", 30, 50, score=0.71)])
    doc = to_document(incidents[0], cfg(), LATE)
    assert doc["status"] == CONFIRMED and doc["confidence"] == "high"
    assert doc["categories"] == ["ddos"] and doc["category"] == "ddos"
    assert doc["snort_sids"] == ["1:1000001"] and doc["ml_max_score"] == 0.71
    assert doc["incident_start"] == at(30) and doc["incident_end"] == at(50)


def test_bad_documents_are_counted_not_fatal():
    incidents, stats = run([("bad", {"@timestamp": "2026-12-11T09:26:00"})], [("bad2", {})])
    assert incidents == [] and stats.bad == 2


def test_parse_time_accepts_z_and_offsets():
    assert parse_time("2026-12-11T13:26:34.386Z") == parse_time("2026-12-11T09:26:34.386-04:00")


def test_victim_sending_multicast_or_broadcast_is_not_swapped():
    # Victim gửi mDNS / DHCP / IGMP: đích không phải một máy -> không đảo chiều,
    # alert bị loại ở bước lọc phạm vi chứ không thành sự cố "224.0.0.251 tấn công Victim".
    mls = [
        ml("w1", 120, 180, src=VICTIM, dst="224.0.0.251", detector="isolation_forest_window_volume"),
        ml("w2", 120, 180, src=VICTIM, dst="255.255.255.255"),
        ml("w3", 120, 180, src=VICTIM, dst="224.0.0.22"),
    ]
    incidents, stats = run([], mls)
    assert incidents == [] and stats.out_of_scope == 3


def test_is_real_host():
    from normalize import is_real_host
    assert is_real_host(HACKER)
    for ip in ("224.0.0.251", "255.255.255.255", "0.0.0.0", "127.0.0.1", "", None, "khong-phai-ip"):
        assert not is_real_host(ip)


# --- Ghép theo thời gian chồng nhau (v1.1) -----------------------------------

def test_overlap_near_but_not_overlapping_is_not_confirmed():
    # Snort ở giây 80, cửa sổ ML [0, 60]: cách 20 s, trong merge_gap nhưng không chồng nhau.
    incidents, _ = run([snort("s1", 80)], [ml("m1", 0, 60, detector="isolation_forest_window_service")])
    assert sorted(i.status for i in incidents) == [ANOMALY_ONLY, SIGNATURE_ONLY]


def test_tolerance_allows_small_clock_skew():
    incidents, _ = run([snort("s1", 63)], [ml("m1", 0, 60)], config=cfg(match_tolerance_seconds=5))
    assert [i.status for i in incidents] == [CONFIRMED]
    incidents, _ = run([snort("s1", 63)], [ml("m1", 0, 60)], config=cfg(match_tolerance_seconds=0))
    assert sorted(i.status for i in incidents) == [ANOMALY_ONLY, SIGNATURE_ONLY]


def test_ml_only_attack_right_after_ruled_attack_is_separate_anomaly_only():
    # Flood có luật ở phút 0 (Snort + ML cùng báo), rồi slowloris phút 1 chỉ ML thấy.
    snorts = [snort("s1", 10), snort("s2", 40)]
    mls = [ml("w0", 0, 60, detector="isolation_forest_window_volume"),
           ml("w1", 60, 120, detector="isolation_forest_window_volume")]
    incidents, _ = run(snorts, mls)
    assert [(i.status, {a.alert_id for a in i.alerts}) for i in incidents] == [
        (CONFIRMED, {"s1", "s2", "w0"}),
        (ANOMALY_ONLY, {"w1"}),
    ]


def test_overlap_matching_is_per_pair():
    # Alert Snort của Hacker không được ghép với alert ML của Client dù cùng thời điểm.
    incidents, _ = run([snort("s1", 30)], [ml("m1", 0, 60, src=CLIENT)])
    status = {i.attacker_ip: i.status for i in incidents}
    assert status == {HACKER: SIGNATURE_ONLY, CLIENT: ANOMALY_ONLY}


def test_snort_matched_by_long_ml_flow_that_started_earlier():
    # Flow ML dài [0, 300] chứa Snort ở giây 250, dù có flow ngắn hơn bắt đầu sau đó.
    incidents, _ = run([snort("s1", 250)], [ml("m1", 0, 300), ml("m2", 100, 110)])
    by_status = {i.status: {a.alert_id for a in i.alerts} for i in incidents}
    assert by_status[CONFIRMED] == {"s1", "m1"}
    assert by_status[ANOMALY_ONLY] == {"m2"}
