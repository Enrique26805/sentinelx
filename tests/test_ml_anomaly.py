"""Tests for the Isolation Forest anomaly pipeline (sentinelx.ml).

conftest.py has already written a fresh synthetic lab and pointed
SENTINELX_DATA_DIR at it, so load_lab() reads that private copy.
"""

from datetime import UTC, datetime, timedelta

import joblib
import pytest

from sentinelx.ml.evaluate import confusion, evaluate, load_lab, render_markdown
from sentinelx.ml.features import (
    FEATURE_NAMES,
    FeatureBuilder,
    group_windows,
    is_off_hours,
)
from sentinelx.ml.history import build_history
from sentinelx.ml.model import AnomalyModel, train
from sentinelx.synthetic.company import ATTACKER_IPS, CREDENTIAL_MISUSE_IP
from sentinelx.synthetic.generate import START

# Smaller than the defaults so the suite stays fast; still enough to learn from.
WEEKS = 4
TREES = 150


@pytest.fixture(scope="module")
def lab():
    return load_lab()


@pytest.fixture(scope="module")
def model(lab):
    target = {key: lab[key] for key in ("auth", "endpoint", "flows")}
    return train(weeks=WEEKS, n_estimators=TREES, target=target)


def _flow(when, src, dst, port=443):
    return {
        "flow_id": f"flw-{when:%H%M%S}",
        "timestamp": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "network",
        "src_ip": src,
        "dst_ip": dst,
        "dst_port": port,
        "bytes_out": 100,
    }


def test_history_is_normal_activity_before_the_lab_week():
    history = build_history(weeks=2)
    attacker_ips = set(ATTACKER_IPS.values()) | {CREDENTIAL_MISUSE_IP}
    lab_start = START.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert history["auth"] and history["flows"] and history["endpoint"]
    for events in history.values():
        assert all(e["timestamp"] < lab_start for e in events)
    assert not {e["src_ip"] for e in history["auth"]} & attacker_ips
    assert not any(e["alert"] for e in history["endpoint"])


def test_history_is_reproducible():
    assert build_history(weeks=1) == build_history(weeks=1)


def test_brute_force_window_features(lab):
    windows = FeatureBuilder().build(group_windows(lab["auth"], lab["endpoint"], lab["flows"]))
    brute = [w for w in windows if w.entity == ATTACKER_IPS["brute_force"]]
    assert len(brute) == 1
    features = brute[0].features
    assert features["auth_failures"] == 40
    assert features["success_after_failure"] == 1
    assert features["new_user_source_pairs"] == 1  # jsmith never logged in from there
    assert features["off_hours_fraction"] == 1.0  # 02:14 in India
    assert list(features) == list(FEATURE_NAMES)


def test_beacon_regularity_rewards_clockwork_connections():
    start = datetime(2026, 10, 5, 6, 0, tzinfo=UTC)
    clockwork = [
        _flow(start + timedelta(seconds=60 * i), "10.0.0.1", "203.0.113.9") for i in range(8)
    ]
    jittery_gaps = [0, 5, 400, 410, 1500, 1520, 3000, 3500]
    jittery = [_flow(start + timedelta(seconds=s), "10.0.0.2", "203.0.113.9") for s in jittery_gaps]
    windows = FeatureBuilder().build(group_windows([], [], clockwork + jittery))
    by_entity = {w.entity: w.features["beacon_regularity"] for w in windows}
    assert by_entity["10.0.0.1"] == pytest.approx(1.0)
    assert by_entity["10.0.0.2"] < 0.6


def test_feature_builder_remembers_familiar_sources_only_when_learning():
    when = datetime(2026, 10, 5, 5, 0, tzinfo=UTC)
    login = {
        "event_id": "evt-1",
        "timestamp": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "auth",
        "user": "pkumar",
        "src_ip": "198.51.100.11",
        "outcome": "success",
    }
    builder = FeatureBuilder()
    first = builder.build(group_windows([login], [], []), learn=False)[0]
    assert first.features["new_user_source_pairs"] == 1
    builder.build(group_windows([login], [], []), learn=True)
    again = builder.build(group_windows([login], [], []), learn=False)[0]
    assert again.features["new_user_source_pairs"] == 0


def test_off_hours_uses_india_time_and_weekends():
    assert not is_off_hours(datetime(2026, 10, 5, 5, 0, tzinfo=UTC))  # Mon 10:30 IST
    assert is_off_hours(datetime(2026, 10, 5, 20, 0, tzinfo=UTC))  # Tue 01:30 IST
    assert is_off_hours(datetime(2026, 10, 10, 5, 0, tzinfo=UTC))  # Saturday


def test_model_flags_every_attack_scenario_and_explains_why(model, lab):
    results = model.score_events(lab["auth"], lab["endpoint"], lab["flows"])
    flagged = {r["entity"] for r in results if r["is_anomaly"]}
    for ip in (ATTACKER_IPS["brute_force"], ATTACKER_IPS["password_spray"], CREDENTIAL_MISUSE_IP):
        assert ip in flagged
    top = results[0]
    assert top["is_anomaly"]
    assert top["top_features"], "a flagged window must say which features were unusual"
    assert {"feature", "value", "baseline_median", "robust_z"} <= set(top["top_features"][0])
    brute = next(r for r in results if r["entity"] == ATTACKER_IPS["brute_force"])
    assert brute["top_features"][0]["feature"] == "auth_failures"


def test_most_normal_windows_stay_below_the_threshold(model, lab):
    results = model.score_events(lab["auth"], lab["endpoint"], lab["flows"])
    flagged = sum(r["is_anomaly"] for r in results)
    assert flagged <= 0.15 * len(results)


def test_evaluation_beats_the_existing_login_rules_on_recall(model, lab):
    report = evaluate(model, lab)
    forest = report["methods"]["isolation_forest"]
    rules = report["methods"]["existing_login_rules"]
    assert forest["recall"] > rules["recall"]
    assert forest["tp"] + forest["fn"] == report["attack_windows"]
    assert 0.0 <= forest["roc_auc"] <= 1.0
    markdown = render_markdown(report, model.metadata)
    assert "| isolation_forest |" in markdown
    assert "credential_misuse" in markdown


def test_confusion_metrics_on_a_tiny_example():
    result = confusion([True, True, False, False], [True, False, True, False])
    assert (result["tp"], result["fp"], result["fn"], result["tn"]) == (1, 1, 1, 1)
    assert result["precision"] == 0.5
    assert result["recall"] == 0.5
    assert result["false_positive_rate"] == 0.5


def test_save_and_load_round_trip(model, lab, tmp_path):
    path = model.save(tmp_path / "model.joblib")
    assert path.with_suffix(".json").exists()
    loaded = AnomalyModel.load(path)
    original = model.score_events(lab["auth"], lab["endpoint"], lab["flows"])[:5]
    reloaded = loaded.score_events(lab["auth"], lab["endpoint"], lab["flows"])[:5]
    assert [r["anomaly_score"] for r in original] == [r["anomaly_score"] for r in reloaded]


def test_load_rejects_files_that_are_not_sentinelx_models(tmp_path):
    path = tmp_path / "other.joblib"
    joblib.dump({"not": "a model"}, path)
    with pytest.raises(TypeError):
        AnomalyModel.load(path)


def test_training_needs_enough_baseline():
    with pytest.raises(ValueError):
        train(history={"auth": [], "endpoint": [], "flows": []})
    with pytest.raises(ValueError):
        train(weeks=1, threshold_percentile=100)
