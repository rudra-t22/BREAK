"""Check the wording against real rule IDs, including IDs built by Python checks."""

import json
from dataclasses import asdict, replace
from pathlib import Path

from cases import load_cases, scan_cases

from breaksec.models import Finding, Label, ScanResult
from breaksec.priority import URGENCY, attack, threat
from breaksec.report import as_json, as_text


def test_every_reported_rule_has_an_attack():
    cases = load_cases(Path(__file__).parents[1] / "rules")
    found = scan_cases(cases)
    seen = set()
    for findings in found.values():
        for f in findings:
            seen.add(threat(f))
            assert threat(f) in URGENCY, f.rule_id
            assert URGENCY[threat(f)][1].strip(), f.rule_id
            assert attack(f).startswith("Someone "), f.rule_id
            assert attack(replace(f, label=Label.MANUAL_CHECK)).startswith("Someone could ")
    assert seen == set(URGENCY)


def test_new_rules_inherit_their_threat_and_json_only_adds_attack():
    f = Finding("breaksec.t02.new", "orders.ts", 5, "Message", "Advice", Label.MANUAL_CHECK, "", "")
    result = ScanResult([f])
    sentence = attack(f)
    assert "could change /orders/41 to /orders/42" in sentence
    assert json.loads(as_json(result))["findings"] == [{**asdict(f), "attack": sentence}]
    for details in (False, True):
        text = as_text(result, details)
        assert sentence in text and "orders.ts:5" in text
        assert ("Advice" in text) == details


def test_rule_specific_consequences():
    f = Finding("breaksec.t12.upload-no-size-limit", "a.ts", 1, "", "", Label.DETECT_ONLY, "", "")
    assert "storage" in attack(f) and "harmful" not in attack(f)
    assert "disguised" in attack(replace(f, rule_id="breaksec.t12.upload-no-type-check"))
    assert "server" in attack(replace(f, rule_id="breaksec.t11.python-template-injection"))
    assert "accidentally" in attack(replace(f, rule_id="breaksec.t13.env-not-ignored"))
