"""Entropy, behavioural detector, risk scoring and end-to-end scoring scenarios (Patch 7 values)."""
from __future__ import annotations
import os

import pytest

from fileguard.detection.entropy import file_entropy, shannon, suspicious_increase
from fileguard.detection.ransomware import Op, RansomwareDetector
from fileguard.detection.risk import RiskEngine

T0 = 1_700_000_000.0
KNOWN = {"txt", "docx", "pdf"}


def detector():
    return RansomwareDetector(30, 10, 1, 8, 5, KNOWN)


def names(inds):
    return {i.name for i in inds}


@pytest.fixture
def engine(raw_policy):
    r = raw_policy["risk"]
    return RiskEngine(r["weights"], r["severity"], r["max_score"])


# ---- entropy ---------------------------------------------------------------
def test_shannon_extremes():
    assert shannon(b"") == 0.0
    assert shannon(b"aaaaaaaa") == 0.0
    assert shannon(b"ab" * 100) == pytest.approx(1.0)
    assert shannon(bytes(range(256))) == pytest.approx(8.0)


def test_file_entropy_full_sampled_and_error(tmp_path):
    p = tmp_path / "f.bin"
    p.write_bytes(os.urandom(3000))
    full = file_entropy(p, 1 << 20)
    assert full.status == "full" and full.sample_size == 3000
    part = file_entropy(p, 1000)
    assert part.status == "sampled" and part.sample_size == 1000 and part.file_size == 3000
    assert file_entropy(tmp_path / "missing").status.startswith("error:")


def test_text_is_low_and_random_is_high(tmp_path):
    t, r = tmp_path / "t.txt", tmp_path / "r.bin"
    t.write_text("lorem ipsum dolor sit amet\n" * 200)
    r.write_bytes(os.urandom(8192))
    assert file_entropy(t).entropy < 5.0
    assert file_entropy(r).entropy > 7.5


def test_entropy_jump_needs_high_value_and_large_delta():
    assert suspicious_increase(3.0, 7.9, 7.5, 1.5)
    assert not suspicious_increase(7.6, 7.95, 7.5, 1.5)   # already high (e.g. compressed): false-positive guard
    assert not suspicious_increase(3.0, 5.0, 7.5, 1.5)


# ---- behavioural detector --------------------------------------------------
def test_mass_modification_threshold():
    d = detector()
    out = []
    for i in range(9):
        out = d.add(Op(T0 + i, "modified", f"f{i}.txt", ""))
    assert "mass_modification" not in names(out)
    out = d.add(Op(T0 + 9, "modified", "f9.txt", ""))
    assert "mass_modification" in names(out)


def test_mass_modification_honours_directory_spread_setting():
    d = RansomwareDetector(30, 10, 2, 8, 5, KNOWN)
    out = []
    for i in range(10):
        out = d.add(Op(T0 + i, "modified", f"f{i}.txt", ""))
    assert "mass_modification" not in names(out)          # 10 files but only one directory
    out = d.add(Op(T0 + 10, "modified", "sub/f10.txt", "sub"))
    assert "mass_modification" in names(out)              # second directory reached


def test_same_file_repeated_does_not_count_as_mass():
    d = detector()
    out = []
    for i in range(50):
        out = d.add(Op(T0 + i * 0.1, "modified", "same.txt", ""))
    assert names(out) == set()


def test_events_outside_window_expire():
    d = detector()
    for i in range(9):
        d.add(Op(T0 + i, "modified", f"f{i}.txt", ""))
    assert names(d.add(Op(T0 + 100, "modified", "late.txt", ""))) == set()


def test_mass_rename_to_unfamiliar_extension():
    d = detector()
    out = []
    for i in range(8):
        out = d.add(Op(T0 + i, "renamed", f"f{i}.txt", "", old_ext="txt", new_ext="locked"))
    assert {"mass_rename", "suspicious_extension"} <= names(out)


def test_mass_rename_to_known_extension_is_not_suspicious():
    d = detector()
    out = []
    for i in range(8):
        out = d.add(Op(T0 + i, "renamed", f"f{i}.txt", "", old_ext="txt", new_ext="pdf"))
    assert "mass_rename" in names(out) and "suspicious_extension" not in names(out)


def test_mass_deletion_threshold():
    d = detector()
    out = []
    for i in range(4):
        out = d.add(Op(T0 + i, "deleted", f"f{i}.txt", ""))
    assert "mass_deletion" not in names(out)
    assert "mass_deletion" in names(d.add(Op(T0 + 4, "deleted", "f4.txt", "")))


def test_entropy_alone_is_only_a_supporting_low_severity_indicator(engine):
    out = detector().add(Op(T0, "modified", "a.bin", "", entropy_jump=True))
    assert names(out) == {"entropy_increase"}
    assert engine.score(names(out)).severity == "LOW"


# ---- risk scoring ----------------------------------------------------------
def test_risk_values_for_patch7_scenarios(engine):
    rename = engine.score({"unauthorized_modification", "mass_rename", "extension_change"})
    delete = engine.score({"unauthorized_modification", "mass_deletion"})
    everything = engine.score(set(engine.w))
    assert (rename.score, rename.severity) == (65, "HIGH")
    assert (delete.score, delete.severity) == (50, "MEDIUM")
    assert (everything.score, everything.severity) == (100, "CRITICAL")


def test_severity_boundaries(engine):
    assert [engine.severity_for(s) for s in (0, 29, 30, 59, 60, 84, 85, 100)] == \
        ["LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH", "CRITICAL", "CRITICAL"]


def test_unknown_indicators_ignored_and_breakdown_reported(engine):
    r = engine.score({"nonsense", "mass_deletion"})
    assert r.score == 35 and r.breakdown == {"mass_deletion": 35}


# ---- full pipeline scenarios (processor) -----------------------------------
def test_single_baseline_delete_alerts_low(make_files, make_processor):
    files = make_files(5)
    proc = make_processor()
    os.remove(files[0])
    out = proc.handle("deleted", str(files[0]), None, T0)
    assert out and out["risk_score"] == 15 and out["severity"] == "LOW"
    assert isinstance(out["explanation"], dict)


def test_mass_deletion_scores_50(make_files, make_processor):
    files = make_files(10)
    proc = make_processor()
    last = None
    for i, f in enumerate(files[:5]):
        os.remove(f)
        last = proc.handle("deleted", str(f), None, T0 + i) or last
    assert last["risk_score"] == 50 and last["severity"] == "MEDIUM"


def test_mass_rename_with_unfamiliar_extension_scores_65(make_files, make_processor):
    files = make_files(10)
    proc = make_processor()
    last = None
    for i, src in enumerate(files[:8]):
        dst = src.with_suffix(".locked")
        os.rename(src, dst)
        last = proc.handle("renamed", str(src), str(dst), T0 + i) or last
    assert last["risk_score"] == 65 and last["severity"] == "HIGH"


def test_combined_activity_is_capped_at_100(make_files, make_processor):
    files = make_files(20)
    proc = make_processor()
    last = None
    for i, f in enumerate(files[:10]):
        f.write_bytes(os.urandom(8192))
        last = proc.handle("modified", str(f), None, T0 + i * 0.1) or last
    for i, src in enumerate(files[10:18]):
        dst = src.with_suffix(".locked")
        os.rename(src, dst)
        last = proc.handle("renamed", str(src), str(dst), T0 + 2 + i * 0.1) or last
    assert last["risk_score"] == 100 and last["severity"] == "CRITICAL"
    assert {"mass_modification", "entropy_increase", "mass_rename"} <= {i["name"] for i in last["indicators"]}


def test_legitimate_change_is_never_auto_trusted(make_files, make_processor):
    files = make_files(2)
    proc = make_processor()
    rel = files[0].name
    original = proc.baseline[rel]["sha256"]
    files[0].write_text("legitimate edit")
    assert proc.handle("modified", str(files[0]), None, T0)
    assert proc.baseline[rel]["sha256"] == original


def test_new_unbaselined_and_excluded_files_do_not_alert(root, make_files, make_processor):
    make_files(2)
    proc = make_processor()
    fresh = root.path / "fresh.txt"
    fresh.write_text("new")
    assert proc.handle("created", str(fresh), None, T0) is None
    fresh.write_text("edited new")
    assert proc.handle("modified", str(fresh), None, T0 + 1) is None
    junk = root.path / "x.tmp"
    junk.write_text("t")
    assert proc.handle("modified", str(junk), None, T0 + 2) is None


def test_reconcile_finds_missed_modification(make_files, make_processor, stores):
    files = make_files(3)
    proc = make_processor()
    files[1].write_text("changed while watcher was down")
    assert proc.reconcile() == 1
    assert stores[1].health()["depth"] == 1
