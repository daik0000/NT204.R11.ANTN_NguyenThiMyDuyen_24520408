import copy
import math

import pytest
import yaml

from src.alert.config import alert_enabled
from src.utils.config import DEFAULT_CONFIG, load_config


def _load(tmp_path, data):
    path = tmp_path / "settings.yaml"
    path.write_text(yaml.safe_dump(data) if not isinstance(data, str) else data, encoding="utf-8")
    return load_config(str(path))


def test_missing_sections_use_defaults(tmp_path):
    cfg = _load(tmp_path, {"flow": {"tcp_idle_timeout_sec": 100}})
    assert cfg["alert"] == DEFAULT_CONFIG["alert"]
    assert cfg["report"] == DEFAULT_CONFIG["report"]
    assert cfg["flow"]["tcp_idle_timeout_sec"] == 100


def test_default_config_is_not_mutated(tmp_path):
    before = copy.deepcopy(DEFAULT_CONFIG)
    cfg = _load(tmp_path, {"alert": {"suppress_sids": [1]}})
    cfg["alert"]["suppress_sids"].append(2)
    cfg["alert"]["storage"]["path"] = "x"
    assert DEFAULT_CONFIG == before


def test_shipped_settings_yaml_loads():
    cfg = load_config("config/settings.yaml")
    assert cfg["alert"]["severity_map"] == {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}
    assert cfg["report"]["top_n"] == 10


def test_partial_alert_section_is_merged(tmp_path):
    cfg = _load(tmp_path, {"alert": {"min_severity": "HIGH", "storage": {"path": "out/a.jsonl"}}})
    assert cfg["alert"]["min_severity"] == "HIGH"
    assert cfg["alert"]["storage"] == {"type": "jsonl", "path": "out/a.jsonl"}
    assert cfg["alert"]["window_seconds"] == 60


@pytest.mark.parametrize("text", ["alert:\n", "alert: null\n", "alert: {}\n", "report:\n", "alert:\n  storage:\n"])
def test_null_or_empty_sections_keep_defaults(tmp_path, text):
    cfg = _load(tmp_path, text)
    assert cfg["alert"] == DEFAULT_CONFIG["alert"]
    assert cfg["report"] == DEFAULT_CONFIG["report"]


@pytest.mark.parametrize("cfg, expected", [
    ({}, True),
    ({"alert": None}, True),
    ({"alert": {}}, True),
    ({"alert": {"window_seconds": 5}}, True),
    ({"alert": {"enabled": True}}, True),
    ({"alert": {"enabled": False}}, False),
    ({"engine": {"enabled": False}}, True),
    (None, True),
    ({"alert": {"enabled": None}}, True),
])
def test_alert_enabled(cfg, expected):
    assert alert_enabled(cfg) is expected


def test_alert_enabled_always_returns_bool():
    for cfg in (None, {}, {"alert": None}, {"alert": {"enabled": None}}, {"alert": {"enabled": False}}):
        assert type(alert_enabled(cfg)) is bool


def test_alert_enabled_from_load_config(tmp_path):
    assert alert_enabled(_load(tmp_path, "alert:\n  enabled:\n")) is True
    assert alert_enabled(_load(tmp_path, {"alert": None})) is True
    assert alert_enabled(_load(tmp_path, {"alert": {"enabled": False}})) is False


@pytest.mark.parametrize("section, bad", [
    ("alert", {"enabled": "yes"}),
    ("alert", {"enabled": 1}),
    ("alert", {"severity_map": [1, 2]}),
    ("alert", {"severity_map": {1: "SEVERE"}}),
    ("alert", {"severity_map": {1: "low"}}),
    ("alert", {"severity_map": {1: 3}}),
    ("alert", {"severity_map": {0: "LOW"}}),
    ("alert", {"severity_map": {-1: "LOW"}}),
    ("alert", {"severity_map": {"high": "LOW"}}),
    ("alert", {"severity_map": {True: "LOW"}}),
    ("alert", {"severity_map": {1.5: "LOW"}}),
    ("alert", {"default_severity": "NONE"}),
    ("alert", {"default_severity": 2}),
    ("alert", {"min_severity": "info"}),
    ("alert", {"suppress_sids": 5}),
    ("alert", {"suppress_sids": ["1"]}),
    ("alert", {"suppress_sids": [True]}),
    ("alert", {"suppress_sids": [1.5]}),
    ("alert", {"window_seconds": 0}),
    ("alert", {"window_seconds": -1}),
    ("alert", {"window_seconds": True}),
    ("alert", {"window_seconds": "60"}),
    ("alert", {"window_seconds": math.nan}),
    ("alert", {"window_seconds": math.inf}),
    ("alert", {"storage": "output/a.jsonl"}),
    ("alert", {"storage": {"type": "sqlite"}}),
    ("alert", {"storage": {"path": ""}}),
    ("alert", {"storage": {"path": "   "}}),
    ("alert", {"storage": {"path": 5}}),
    ("alert", {"storage": {"typo": "x"}}),
    ("alert", {"typo": 1}),
    ("report", {"top_n": 0}),
    ("report", {"top_n": True}),
    ("report", {"top_n": 2.5}),
    ("report", {"top_n": "10"}),
    ("report", {"rank_by": "sid"}),
    ("report", {"time_bucket": "day"}),
    ("report", {"typo": 1}),
])
def test_invalid_values_raise_value_error(tmp_path, section, bad):
    with pytest.raises(ValueError, match="Config error"):
        _load(tmp_path, {section: bad})


@pytest.mark.parametrize("text", ["alert: 5\n", "alert: [1]\n", "report: oops\n"])
def test_section_of_wrong_type_raises(tmp_path, text):
    with pytest.raises(ValueError, match="Config error"):
        _load(tmp_path, text)


def test_error_message_names_the_key(tmp_path):
    with pytest.raises(ValueError, match=r"alert\.window_seconds"):
        _load(tmp_path, {"alert": {"window_seconds": 0}})
    with pytest.raises(ValueError, match=r"alert\.severity_map\[1\]"):
        _load(tmp_path, {"alert": {"severity_map": {1: "SEVERE"}}})


def test_valid_custom_values_are_accepted(tmp_path):
    cfg = _load(tmp_path, {
        "alert": {"severity_map": {1: "HIGH", 7: "LOW"}, "default_severity": "MEDIUM",
                  "min_severity": "CRITICAL", "suppress_sids": [1000001], "window_seconds": 0.5},
        "report": {"top_n": 3, "rank_by": "alerts", "time_bucket": "minute"},
    })
    assert cfg["alert"]["window_seconds"] == 0.5
    assert cfg["alert"]["severity_map"] == {1: "HIGH", 7: "LOW"}     # replaces the default map, not merged
    assert cfg["report"] == {"top_n": 3, "rank_by": "alerts", "time_bucket": "minute"}
