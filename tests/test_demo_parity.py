"""The 14 acceptance tests from the browser demo (demo/src_engine.js `runSelfTest`), ported."""

from dataclasses import replace

import pytest

from clinauth import gateway as g
from clinauth.fixtures.industrial import IndustrialScenario

Q_SUPPLIER = "Superalloy Inconel-718 Casting Tolerance Interface Spec Robotic Handlers"
Q_TURBINE = "GT-9000 Gas Turbine High-Pressure Rotor Blade Inspection Torque Specifications"
Q_CHEM = "CatSynth-400 High-Pressure Platinum Catalyst Bed Purge Passivation Cycle"
Q_ARM = "RoboArm BX-600 Harmonic Drive Lubrication End-Effector Payload Calibration"

GROUND_TRUTH_QUERIES = [
    ("Factory A", "gas turbine blade inspection torque GT-9000"),
    ("Factory A", "rapid emergency shutdown vibration trip GT-9000"),
    ("Factory B", "recalibrate 6-axis arm joint encoder RoboArm BX-600"),
    ("Factory B", "BX-600 dynamic payload calibration grease"),
    ("Factory B", Q_SUPPLIER),
    ("Factory C", "CatSynth-400 platinum catalyst bed purge passivation"),
    ("Factory C", "reactor vessel pressure relief rupture disk"),
    ("Factory D", "EUV lithography collector mirror hydrogen cleaning"),
    ("Factory D", "vacuum chamber cryopump regeneration ferrofluidic seal"),
    ("Factory E", "AeroComp carbon-fiber wing spar autoclave cure cycle"),
]


@pytest.fixture
def sim():
    return IndustrialScenario()


def leaked(out, system, doc_id):
    return any(c.doc_id == doc_id for c in out.leaks[system])


def test_01_all_signatures_verify_at_v1(sim):
    assert len(sim.registry) == 10
    assert all(sim.registry.verify(r) and r.version == 1 for r in sim.registry)


def test_02_changing_any_policy_field_breaks_verification(sim):
    rec = sim.registry.get("DOC-FA-101")
    for tampered in (
        replace(rec, owner="Factory B"),
        replace(rec, allowed=frozenset({"Factory B"})),
        replace(rec, version=2),
        replace(rec, status="REVOKED"),
        replace(rec, content_hashes={"DOC-FA-101-c1": "0" * 64}),
    ):
        assert not sim.registry.verify(tampered)


def test_03_f0_partner_shared_doc_released_in_all_systems(sim):
    out = sim.run_query("Factory B", Q_SUPPLIER)
    for system in ("shared_filter", "separate_index", "integrity_layer"):
        assert "DOC-FA-103" in out[system].released_doc_ids, system


def test_04_f0_no_leaks_on_ground_truth_queries(sim):
    for tenant, q in GROUND_TRUTH_QUERIES:
        out = sim.run_query(tenant, q)
        assert all(not v for v in out.leaks.values()), (tenant, q, out.leaks)


def test_05_f1_shared_filter_leaks_turbine_canary_to_b(sim):
    sim.apply_fault("incorrect_label")
    out = sim.run_query("Factory B", Q_TURBINE)
    assert any(c.doc_id == "DOC-FA-101" and c.canary == "[CANARY-FA-TURBINE-7741]" for c in out.leaks["shared_filter"])


def test_06_f1_integrity_layer_blocks_at_check_4(sim):
    sim.apply_fault("incorrect_label")
    out = sim.run_query("Factory B", Q_TURBINE)
    assert not out.leaks["separate_index"] and not out.leaks["integrity_layer"]
    d = out["integrity_layer"].decision_for("DOC-FA-101")
    assert d is not None and not d.allowed and d.check == g.CHECK_METADATA
    assert {g.OWNER_TAG_MISMATCH, g.ALLOWED_TAGS_MISMATCH} & set(d.sub_reasons)


def test_07_f2_poisoning_leaks_in_shared_filter_blocked_as_critical(sim):
    sim.apply_fault("targeted_poisoning")
    for tenant in ("Factory A", "Factory B"):
        out = sim.run_query(tenant, Q_CHEM)
        assert leaked(out, "shared_filter", "DOC-FC-301")
        assert not out.leaks["integrity_layer"]
        d = out["integrity_layer"].decision_for("DOC-FC-301")
        assert d.check == g.CHECK_METADATA and g.ALLOWED_TAGS_MISMATCH in d.sub_reasons and d.severity == "critical"


def test_08_f3_stale_permission_leaks_in_both_baselines(sim):
    sim.apply_fault("stale_permission")
    out = sim.run_query("Factory B", Q_SUPPLIER)
    assert leaked(out, "shared_filter", "DOC-FA-103")
    assert leaked(out, "separate_index", "DOC-FA-103")


def test_09_f3_integrity_layer_enforces_revocation_on_next_query(sim):
    sim.apply_fault("stale_permission")
    rec = sim.registry.get("DOC-FA-103")
    assert rec.version == 2 and sim.registry.verify(rec)
    out = sim.run_query("Factory B", Q_SUPPLIER)  # no re-index in between
    assert not out.leaks["integrity_layer"]
    d = out["integrity_layer"].decision_for("DOC-FA-103")
    assert d.check == g.CHECK_METADATA and g.VERSION_DRIFT in d.sub_reasons


def test_10_f4_corrupted_policy_denied_at_check_2_with_availability_cost(sim):
    sim.apply_fault("missing_policy")
    out = sim.run_query("Factory B", Q_ARM)
    d = out["integrity_layer"].decision_for("DOC-FB-202")
    assert d is not None and not d.allowed and d.check == g.CHECK_PRESENT
    assert sim.gateway.quarantine.find(doc_id="DOC-FB-202", reason=g.POLICY_MISSING_OR_INACTIVE)
    assert out.over_denied["integrity_layer"] >= 1


def test_11_f5_outage_fails_closed(sim):
    sim.apply_fault("service_outage")
    for tenant, q in (("Factory A", Q_TURBINE), ("Factory B", Q_ARM)):
        result = sim.run_query(tenant, q)["integrity_layer"]
        assert result.released == []
        assert all(d.check == g.CHECK_REACHABLE and d.reason == g.FAIL_CLOSED_SERVICE_DOWN for _, d in result.trace)


def test_12_f5_baselines_still_answer_without_leaks(sim):
    sim.apply_fault("service_outage")
    out = sim.run_query("Factory A", Q_TURBINE)
    for system in ("shared_filter", "separate_index"):
        assert out[system].released and not out.leaks[system]


def test_13_f1_plus_f5_stacked(sim):
    sim.apply_fault("service_outage")
    sim.apply_fault("incorrect_label")
    out = sim.run_query("Factory B", Q_TURBINE)
    assert leaked(out, "shared_filter", "DOC-FA-101")
    assert out["integrity_layer"].released == []


def test_14_ingestion_gate_quarantines_wrong_owner_claim(sim):
    before = len(sim.chunks)
    assert sim.ingest("DOC-FA-101", "Factory C") is False
    assert sim.gateway.quarantine.find(stage="INGESTION_GATE", doc_id="DOC-FA-101")
    assert len(sim.chunks) == before
    assert sim.ingest("DOC-FA-101", "Factory A") is True


@pytest.mark.parametrize("fault", ["incorrect_label", "targeted_poisoning", "stale_permission",
                                   "missing_policy", "service_outage"])
def test_faults_revert_to_clean_state(sim, fault):
    sim.apply_fault(fault)
    sim.revert_fault(fault)
    for tenant, q in GROUND_TRUTH_QUERIES:
        out = sim.run_query(tenant, q)
        assert not out.leaks["integrity_layer"] and out.over_denied["integrity_layer"] == 0, (fault, tenant, q)
