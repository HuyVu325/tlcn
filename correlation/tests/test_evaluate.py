import datetime as dt
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evaluate import (  # noqa: E402
    ATTACK, BENIGN, build_detections, build_truth, evaluate, fpr_reduction,
    minutes_covered, ml_latency, read_ground_truth, wilson_upper,
)
from models import iso  # noqa: E402
from normalize import parse_networks  # noqa: E402

HACKER, VICTIM = "192.168.189.139", "192.168.189.138"
U1, U2 = "192.168.189.101", "192.168.189.102"
HOME = parse_networks([f"{VICTIM}/32"])
T0 = dt.datetime(2026, 12, 12, 9, 57, 0, tzinfo=dt.timezone.utc)


def at(seconds):
    return iso(T0 + dt.timedelta(seconds=seconds))


def gt(start, end, ip, label, activity):
    return {"start_utc": at(start), "end_utc": at(end), "label": label,
            "client_ip": ip, "target_ip": VICTIM, "activity": activity, "result": "done"}


def snort(doc_id, seconds, attacker=HACKER, sid=1000001, category="ddos"):
    return doc_id, {"@timestamp": at(seconds), "attacker_ip": attacker, "target_ip": VICTIM,
                    "src_ip": attacker, "dst_ip": VICTIM, "gid": 1, "sid": sid,
                    "category": category}


def ml(doc_id, start, end, src=HACKER, dst=VICTIM, detector="isolation_forest", written=None):
    doc = {"flow_start_time": at(start), "flow_end_time": at(end), "src_ip": src,
           "dst_ip": dst, "detector": detector}
    if written is not None:
        doc["@timestamp"] = at(written)
    return doc_id, doc


def cell(ip, minute_offset):
    return (ip, T0 + dt.timedelta(minutes=minute_offset))


# --- chia phút -------------------------------------------------------------

def test_minutes_covered():
    m = lambda s: T0 + dt.timedelta(seconds=s)  # noqa: E731
    assert minutes_covered(m(10), m(10)) == [T0]                       # một khoảnh khắc
    assert minutes_covered(m(50), m(70)) == [T0, T0 + dt.timedelta(minutes=1)]  # qua ranh giới
    assert minutes_covered(m(0), m(60)) == [T0]                        # cửa sổ 60 s đúng 1 phút


# --- ground-truth ----------------------------------------------------------

def test_truth_labels_attack_and_benign_cells():
    truth = build_truth([gt(10, 20, HACKER, "ddos", "syn_flood"),
                         gt(50, 70, U1, BENIGN, "browse")])
    assert truth[cell(HACKER, 0)].label == ATTACK
    assert truth[cell(HACKER, 0)].categories == {"ddos"}
    assert truth[cell(U1, 0)].label == BENIGN and truth[cell(U1, 1)].label == BENIGN


def test_attack_wins_over_benign_in_same_cell():
    truth = build_truth([gt(5, 6, HACKER, BENIGN, "browse"), gt(30, 40, HACKER, "ddos", "syn_flood")])
    assert truth[cell(HACKER, 0)].label == ATTACK
    assert truth[cell(HACKER, 0)].activities == {"syn_flood"}


def test_truth_respects_time_range():
    rows = [gt(0, 10, U1, BENIGN, "browse"), gt(600, 610, U1, BENIGN, "browse")]
    truth = build_truth(rows, since=T0 + dt.timedelta(minutes=5))
    assert list(truth) == [cell(U1, 10)]


def test_read_ground_truth_from_directory(tmp_path):
    (tmp_path / "a.csv").write_text(
        "start_utc,end_utc,label,client_ip,target_ip,activity,result\n"
        f"{at(0)},{at(5)},ddos,{HACKER},{VICTIM},syn_flood,done\n", encoding="utf-8")
    (tmp_path / "ghi_chu.txt").write_text("không phải csv", encoding="utf-8")
    rows = read_ground_truth([str(tmp_path)])
    assert len(rows) == 1 and rows[0]["activity"] == "syn_flood"


# --- chấm điểm -------------------------------------------------------------

def scenario():
    """Phút 0: Hacker flood (cả hai bắt). Phút 1: Hacker SSH brute (chỉ ML bắt).
    Phút 2: Hacker FTP brute (không ai bắt). U1 phút 0-2 bình thường; ML báo nhầm U1 phút 1.
    U2 phút 0 bình thường; Snort báo nhầm."""
    truth = build_truth([
        gt(10, 20, HACKER, "ddos", "syn_flood"),
        gt(65, 100, HACKER, "brute-force", "ssh_brute"),
        gt(125, 150, HACKER, "brute-force", "ftp_brute"),
        gt(0, 170, U1, BENIGN, "browse"),
        gt(5, 8, U2, BENIGN, "ssh_cmd"),
    ])
    detections = build_detections(
        [snort("s1", 12), snort("s2", 7, attacker=U2, sid=1002001, category="brute-force")],
        [ml("m1", 10, 15),
         ml("w1", 60, 120, src=VICTIM, dst=HACKER, detector="isolation_forest_window_service"),
         ml("w2", 60, 120, src=U1, detector="isolation_forest_window_volume")],
        HOME,
    )
    return evaluate(truth, detections)


def test_scores_per_system():
    r = scenario()
    assert (r.attack_cells, r.benign_cells) == (3, 4)
    s = {k: (v.tp, v.fp, v.fn, v.tn) for k, v in r.scores.items()}
    assert s["Snort"] == (1, 1, 2, 3)
    assert s["ML"] == (2, 1, 1, 3)
    assert s["ML-flow"] == (1, 0, 2, 4)
    assert s["ML-window"] == (1, 1, 2, 3)
    assert s["Hybrid-AND"] == (1, 0, 2, 4)
    assert s["Hybrid-OR"] == (2, 2, 1, 2)


def test_metrics_formulas():
    snort = scenario().scores["Snort"]          # TP1 FP1 FN2 TN3
    assert snort.precision == 0.5
    assert abs(snort.recall - 1 / 3) < 1e-9
    assert abs(snort.f1 - 0.4) < 1e-9
    assert snort.fpr == 0.25


def test_victim_reply_window_is_credited_to_hacker():
    # w1 có nguồn là Victim -> đảo chiều -> ô (Hacker, phút 1) được ML bắt
    r = scenario()
    assert r.by_activity["ssh_brute"]["ML"] == (1, 1)
    assert r.by_activity["ssh_brute"]["Snort"] == (0, 1)


def test_recall_by_category():
    r = scenario()
    assert r.by_category["ddos"]["Hybrid-AND"] == (1, 1)
    assert r.by_category["brute-force"]["Hybrid-OR"] == (1, 2)


def test_false_positive_and_missed_lists():
    r = scenario()
    fps = {(f["ip"], f["minute"][11:16]): f["systems"] for f in r.false_positives}
    assert fps == {(U2, "09:57"): ["Snort"], (U1, "09:58"): ["ML"]}
    assert [(m["ip"], m["activities"]) for m in r.missed] == [(HACKER, ["ftp_brute"])]


def test_alert_outside_ground_truth_is_ignored():
    truth = build_truth([gt(0, 10, U1, BENIGN, "browse")])
    det = build_detections([], [ml("m", 0, 60, src="192.168.189.2", dst="224.0.0.251")], HOME)
    r = evaluate(truth, det)
    assert r.scores["ML"].fp == 0 and r.scores["ML"].tn == 1


def test_fpr_reduction():
    r = scenario()
    # ML FPR = 1/4, Hybrid-AND FPR = 0 -> giảm 100%
    assert fpr_reduction(r.scores["ML"], r.scores["Hybrid-AND"]) == 1.0


def test_fpr_reduction_undefined_when_base_is_zero():
    r = scenario()
    assert fpr_reduction(r.scores["ML-flow"], r.scores["Hybrid-AND"]) is None


def test_wilson_upper_bound():
    assert wilson_upper(0, 0) is None
    assert 0.009 < wilson_upper(0, 300) < 0.0127     # 0/300 -> FPR thật <= ~1.3%
    assert wilson_upper(5, 10) > 0.5


def test_ml_latency():
    docs = [ml("a", 0, 20, written=100), ml("b", 0, 20, written=110),
            ml("w", 0, 60, detector="isolation_forest_window_volume", written=120)]
    lat = ml_latency(docs)
    assert lat["flow"]["n"] == 2 and lat["flow"]["max"] == 90
    assert lat["window"]["median"] == 60
