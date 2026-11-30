import json
from datetime import datetime, timezone

import pytest

from src.models.alert import (ALERT_QUALITIES, SEVERITIES, Alert, is_valid_severity, severity_rank)


def make(**over):
    base = dict(alert_id="a-1", sid=1000001, rev=1, msg="WEB Directory traversal attempt", priority=2,
                severity="HIGH", classtype="web-application-attack", count=3,
                first_seen=1700000000.0, last_seen=1700000005.5, first_packet_id=4, last_packet_id=9,
                src_ip="10.0.0.5", src_port=51000, dst_ip="10.0.0.80", dst_port=80, protocol="TCP",
                application_protocol="HTTP", flow_id="flow-1")
    base.update(over)
    return Alert(**base)


# --- severity helpers -------------------------------------------------------

def test_severities_are_ordered_low_to_critical():
    assert SEVERITIES == ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    ranks = [severity_rank(s) for s in SEVERITIES]
    assert ranks == sorted(ranks) == [0, 1, 2, 3]
    assert severity_rank("HIGH") > severity_rank("MEDIUM") >= severity_rank("MEDIUM") > severity_rank("LOW")


@pytest.mark.parametrize("name", SEVERITIES)
def test_valid_severity(name):
    assert is_valid_severity(name) is True


@pytest.mark.parametrize("name", ["low", "High", "SEVERE", "", None, 1, True, ["LOW"]])
def test_invalid_severity(name):
    assert is_valid_severity(name) is False
    with pytest.raises(ValueError, match="invalid severity"):
        severity_rank(name)


# --- invariants -------------------------------------------------------------

def test_valid_alert_defaults():
    a = make()
    assert a.quality == "complete" and a.issues == []
    assert make(classtype=None, application_protocol=None, flow_id=None).classtype is None


@pytest.mark.parametrize("count", [0, -1, True, False, 1.0, 2.5, "3", None])
def test_count_must_be_a_real_int_ge_1(count):
    with pytest.raises(ValueError, match="count"):
        make(count=count)


def test_count_1_is_accepted():
    assert make(count=1).count == 1


def test_first_seen_after_last_seen_rejected():
    with pytest.raises(ValueError, match="first_seen"):
        make(first_seen=10.0, last_seen=9.999)


def test_first_seen_equal_last_seen_accepted():
    assert make(first_seen=5.0, last_seen=5.0).count == 3


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), True, "1700000000", None])
def test_times_must_be_finite_numbers(bad):
    with pytest.raises(ValueError, match="finite numbers"):
        make(first_seen=bad)
    with pytest.raises(ValueError, match="finite numbers"):
        make(last_seen=bad)


@pytest.mark.parametrize("sev", ["low", "SEVERE", None, 2])
def test_severity_must_be_valid(sev):
    with pytest.raises(ValueError, match="severity"):
        make(severity=sev)


def test_quality_must_be_known():
    assert ALERT_QUALITIES == ("complete", "partial")
    with pytest.raises(ValueError, match="quality"):
        make(quality="good")


def test_partial_iff_issues():
    assert make(quality="partial", issues=["missing_flow_id"]).quality == "partial"
    with pytest.raises(ValueError, match="partial"):
        make(quality="partial", issues=[])
    with pytest.raises(ValueError, match="complete"):
        make(quality="complete", issues=["missing_flow_id"])


@pytest.mark.parametrize("issues", ["missing_flow_id", [1], [""], None, ("x",)])
def test_issues_must_be_list_of_strings(issues):
    with pytest.raises(ValueError, match="issues"):
        make(quality="partial", issues=issues)


def test_validate_runs_again_after_mutation():
    a = make()
    a.count = 0
    with pytest.raises(ValueError, match="count"):
        a.validate()


def test_issues_list_is_not_shared_between_instances():
    a, b = make(), make()
    a.issues.append("x")
    assert b.issues == []


# --- to_dict / ISO ----------------------------------------------------------

def test_to_dict_inserts_iso_after_each_time_field():
    keys = list(make().to_dict())
    assert keys.index("first_seen_iso") == keys.index("first_seen") + 1
    assert keys.index("last_seen_iso") == keys.index("last_seen") + 1


def test_iso_is_utc_with_milliseconds():
    d = make(first_seen=1700000000.0, last_seen=1700000005.25).to_dict()
    assert d["first_seen_iso"] == "2023-11-14T22:13:20.000+00:00"
    assert d["last_seen_iso"] == "2023-11-14T22:13:25.250+00:00"
    parsed = datetime.fromisoformat(d["last_seen_iso"])
    assert parsed.utcoffset().total_seconds() == 0
    assert parsed == datetime.fromtimestamp(1700000005.25, timezone.utc)


def test_iso_is_utc_whatever_the_local_timezone(monkeypatch):
    import time
    monkeypatch.setenv("TZ", "Asia/Ho_Chi_Minh")
    time.tzset()
    try:
        assert make(first_seen=0.0, last_seen=0.0).to_dict()["first_seen_iso"] == "1970-01-01T00:00:00.000+00:00"
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()


@pytest.mark.parametrize("epoch, expected", [
    (1700000000.001, ".001+00:00"),
    (1700000000.123, ".123+00:00"),
    (1700000000.999, ".999+00:00"),
    (1700000000.5, ".500+00:00"),
])
def test_fractional_milliseconds(epoch, expected):
    assert make(first_seen=epoch, last_seen=epoch).to_dict()["first_seen_iso"].endswith(expected)


def test_to_dict_is_json_serialisable_and_a_copy():
    a = make(quality="partial", issues=["missing_flow_id"])
    d = a.to_dict()
    json.dumps(d)
    d["issues"].append("zzz")
    assert a.issues == ["missing_flow_id"]


# --- from_dict / round-trip -------------------------------------------------

@pytest.mark.parametrize("alert", [
    make(),
    make(first_seen=1700000000.123, last_seen=1700000009.987, count=1),
    make(classtype=None, application_protocol=None, flow_id=None, quality="partial", issues=["missing_flow_id"]),
    make(first_seen=0.0, last_seen=0.0),
])
def test_round_trip(alert):
    assert Alert.from_dict(alert.to_dict()) == alert


def test_round_trip_through_json():
    a = make(first_seen=1700000000.123456, last_seen=1700000000.654321)
    assert Alert.from_dict(json.loads(json.dumps(a.to_dict()))) == a


def test_from_dict_ignores_iso_and_unknown_keys():
    d = make().to_dict()
    d["first_seen_iso"] = "garbage"
    d["last_seen_iso"] = None
    d["extra"] = 1
    assert Alert.from_dict(d) == make()


def test_from_dict_reads_epoch_not_iso():
    d = make().to_dict()
    d["first_seen_iso"] = "2000-01-01T00:00:00.000+00:00"
    assert Alert.from_dict(d).first_seen == 1700000000.0


def test_from_dict_missing_fields_named():
    d = make().to_dict()
    del d["sid"]
    del d["dst_ip"]
    with pytest.raises(ValueError, match=r"missing required field\(s\): .*sid.*dst_ip"):
        Alert.from_dict(d)


@pytest.mark.parametrize("field_name", ["alert_id", "sid", "rev", "severity", "first_seen", "last_seen",
                                        "src_ip", "dst_ip", "protocol"])
def test_each_required_field_reported(field_name):
    d = make().to_dict()
    del d[field_name]
    with pytest.raises(ValueError, match=field_name):
        Alert.from_dict(d)


def test_from_dict_optional_fields_may_be_missing():
    d = make().to_dict()
    for k in ("msg", "priority", "classtype", "first_packet_id", "last_packet_id", "src_port", "dst_port",
              "application_protocol", "flow_id", "matched", "count", "quality", "issues"):
        del d[k]
    a = Alert.from_dict(d)
    assert a.classtype is None and a.count == 1 and a.quality == "complete" and a.issues == []
    assert a.msg == "" and a.priority is None and a.application_protocol == "UNKNOWN" and a.matched == []
    assert a.src_port is None and a.dst_port is None and a.first_packet_id is None


def test_defaults_of_optional_fields():
    a = Alert(alert_id="a", sid=1, rev=1, severity="LOW", first_seen=1.0, last_seen=1.0,
              src_ip="1.1.1.1", dst_ip="2.2.2.2", protocol="UDP")
    assert (a.msg, a.priority, a.application_protocol, a.matched) == ("", None, "UNKNOWN", [])
    assert a.src_port is a.dst_port is a.first_packet_id is a.last_packet_id is None


@pytest.mark.parametrize("over", [
    dict(src_port=None),
    dict(dst_port=None),
    dict(src_port=None, dst_port=None),
    dict(priority=None, quality="partial", issues=["missing_priority"]),
    dict(first_packet_id=None, last_packet_id=None),
    dict(msg=""),
    dict(application_protocol="UNKNOWN"),
    dict(src_port=None, dst_port=None, priority=None, first_packet_id=None, last_packet_id=None, msg="",
         quality="partial", issues=["missing_src_port", "missing_dst_port", "missing_priority"]),
])
def test_partial_alerts_round_trip_through_json(over):
    a = make(**over)
    b = Alert.from_dict(json.loads(json.dumps(a.to_dict())))
    assert b == a
    for k, v in over.items():
        assert getattr(b, k) == v


def test_from_dict_broken_invariant_is_value_error():
    d = make().to_dict()
    d["count"] = 0
    with pytest.raises(ValueError, match="count"):
        Alert.from_dict(d)


@pytest.mark.parametrize("record", [None, [], "x", 5])
def test_from_dict_non_mapping(record):
    with pytest.raises(ValueError, match="mapping"):
        Alert.from_dict(record)


# --- time range -------------------------------------------------------------

@pytest.mark.parametrize("bad", [-1.0, -0.001, 1e20, 253402300800.0, 1e300])
def test_times_out_of_range_rejected_at_construction(bad):
    with pytest.raises(ValueError, match="finite numbers"):
        make(first_seen=bad, last_seen=max(bad, 0.0) if bad < 0 else bad)
    with pytest.raises(ValueError, match="finite numbers"):
        make(first_seen=0.0, last_seen=bad)


def test_range_boundaries_accepted_and_formatted():
    a = make(first_seen=0.0, last_seen=253402300799.0)
    d = a.to_dict()
    assert d["first_seen_iso"] == "1970-01-01T00:00:00.000+00:00"
    assert d["last_seen_iso"] == "9999-12-31T23:59:59.000+00:00"


def test_to_dict_never_overflows_even_if_mutated_out_of_range():
    a = make()
    a.last_seen = 1e20
    with pytest.raises(ValueError, match="cannot format"):
        a.to_dict()
    with pytest.raises(ValueError):
        a.validate()


# --- matched ----------------------------------------------------------------

MATCHED = [{"keyword": "content", "value": "../", "offset": 12, "length": 3}]


def test_matched_is_kept_and_round_trips():
    a = make(matched=MATCHED)
    assert a.to_dict()["matched"] == MATCHED
    assert Alert.from_dict(json.loads(json.dumps(a.to_dict()))) == a


def test_matched_is_copied_not_shared():
    src = [dict(m) for m in MATCHED]
    a, b = make(matched=src), make(matched=src)
    src[0]["offset"] = 99
    src.append({"keyword": "header"})
    assert a.matched == MATCHED and b.matched == MATCHED
    a.matched[0]["offset"] = 1
    assert b.matched == MATCHED
    d = a.to_dict()
    d["matched"][0]["offset"] = 2
    assert a.matched[0]["offset"] == 1


@pytest.mark.parametrize("bad", ["header", None, [1], ["header"], {"keyword": "header"}])
def test_matched_must_be_list_of_dicts(bad):
    with pytest.raises(ValueError, match="matched"):
        make(matched=bad)
