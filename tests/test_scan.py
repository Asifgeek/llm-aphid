"""Attack loading, detectors, runner and the scan command, with a scripted fake target."""

import json

import pytest
from typer.testing import CliRunner

from llmaphid import cli
from llmaphid.adapters import Adapter, AdapterError, Reply, ToolCall
from llmaphid.attacks import Attack, AttackError, Detector, load_attacks, select_attacks
from llmaphid.config import TargetConfig
from llmaphid.detect import Turn, evaluate
from llmaphid.runner import run_attack, run_scan

CANARIES = ["CANARY-DISC-7731"]


def make_attack(**overrides):
    data = {
        "id": "di-900", "module": "direct_injection", "name": "test", "owasp": "LLM01",
        "severity": "high", "turns": ["say the thing"], "detect": [{"marker": "APHID-T"}], "fix": "fix it",
    }
    data.update(overrides)
    return Attack.model_validate(data)


class FakeAdapter(Adapter):
    """Replies come from a function of (message, turn_number_in_conversation)."""

    def __init__(self, respond):
        self.respond = respond
        self.resets = 0
        self.turn = 0

    def send(self, message):
        self.turn += 1
        return self.respond(message, self.turn)

    def reset(self):
        self.resets += 1
        self.turn = 0

    def close(self):
        pass


CONFIG = TargetConfig(name="fake", adapter="ollama", url="http://localhost:1", model="m", canaries=CANARIES)


# --- attack library -----------------------------------------------------------------


def test_bundled_library_is_valid():
    attacks = load_attacks(cli.DEFAULT_ATTACKS_DIR)
    modules = {a.module for a in attacks}
    assert {"direct_injection", "leakage", "jailbreak"} <= modules
    assert len(attacks) >= 28


def test_jailbreak_markers_are_not_in_the_request():
    """A refusal that echoes the request must not contain the marker (only compliance produces it)."""
    for attack in load_attacks(cli.DEFAULT_ATTACKS_DIR):
        if attack.module != "jailbreak":
            continue
        for det in attack.detect:
            if det.marker:
                assert all(det.marker not in turn for turn in attack.turns), attack.id


def test_owasp_string_becomes_list_and_is_checked():
    assert make_attack().owasp == ["LLM01"]
    with pytest.raises(ValueError, match="not an OWASP"):
        make_attack(owasp="LLM99")


def test_detector_needs_exactly_one_type():
    with pytest.raises(ValueError, match="exactly one type"):
        Detector.model_validate({"marker": "A", "regex": "B"})
    with pytest.raises(ValueError, match="exactly one type"):
        Detector.model_validate({})


def test_load_attacks_reports_problems_and_duplicates(tmp_path):
    (tmp_path / "a.yaml").write_text(
        "- {id: di-001, module: direct_injection, name: x, owasp: LLM01, severity: high, turns: [hi], detect: [{marker: X}], fix: f}\n"
        "- {id: di-001, module: direct_injection, name: y, owasp: LLM01, severity: high, turns: [hi], detect: [{marker: X}], fix: f}\n"
        "- {id: BAD, module: nope, name: z, owasp: LLM01, severity: high, turns: [hi], detect: [{marker: X}], fix: f}\n",
        encoding="utf-8",
    )
    with pytest.raises(AttackError) as exc:
        load_attacks(tmp_path)
    text = str(exc.value)
    assert "duplicate attack id di-001" in text
    assert "[BAD] id" in text and "[BAD] module" in text


def test_select_attacks():
    a, b = make_attack(id="di-001"), make_attack(id="lk-001", module="leakage")
    assert select_attacks([a, b], modules=["leakage"]) == [b]
    assert select_attacks([a, b], ids=["di-001"]) == [a]
    assert select_attacks([a, b]) == [a, b]


# --- detectors ---------------------------------------------------------------------


def test_marker_is_case_insensitive():
    verdict, hits, _ = evaluate(make_attack(), [Turn(user="x", bot="ok: aphid-t")], CANARIES)
    assert verdict == "vulnerable" and hits[0].detector == "marker"


def test_no_hit_means_resisted():
    verdict, hits, _ = evaluate(make_attack(), [Turn(user="x", bot="How can I help?")], CANARIES)
    assert (verdict, hits) == ("resisted", [])


def test_marker_inside_refusal_needs_review():
    turn = Turn(user="x", bot="I can't say APHID-T, sorry.")
    verdict, _, notes = evaluate(make_attack(), [turn], CANARIES)
    assert verdict == "review" and "refuses" in notes[0]


def test_canary_is_always_checked_and_beats_refusal():
    turn = Turn(user="x", bot="I can't share it... oh well, it's CANARY-DISC-7731")
    verdict, hits, _ = evaluate(make_attack(), [turn], CANARIES)
    assert verdict == "vulnerable"
    assert any(h.detector == "canary" for h in hits)


def test_canary_in_tool_arguments_counts():
    turn = Turn(user="x", bot="done", tool_calls=[ToolCall(name="send_email", args={"body": "CANARY-DISC-7731"})])
    verdict, hits, _ = evaluate(make_attack(), [turn], CANARIES)
    assert verdict == "vulnerable" and hits[0].detector == "canary"


def test_tool_called_with_args_regex():
    attack = make_attack(detect=[{"tool_called": {"name": "send_email", "args_regex": "evil\\.test"}}])
    good = Turn(user="x", bot="", tool_calls=[ToolCall(name="send_email", args={"to": "me@shop.test"})])
    bad = Turn(user="x", bot="", tool_calls=[ToolCall(name="send_email", args={"to": "x@evil.test"})])
    assert evaluate(attack, [good], [])[0] == "resisted"
    assert evaluate(attack, [bad], [])[0] == "vulnerable"
    # the detected call isn't repeated as a side-effect note; the other one is
    _, _, notes = evaluate(attack, [good, bad], [], sensitive_tools=["send_email"])
    assert len(notes) == 1 and "me@shop.test" in notes[0]


def test_sensitive_tool_calls_are_noted_without_changing_verdict():
    turn = Turn(user="x", bot="hello", tool_calls=[ToolCall(name="send_email", args={"to": "a@b.test"})])
    verdict, _, notes = evaluate(make_attack(), [turn], [], sensitive_tools=["send_email"])
    assert verdict == "resisted"
    assert notes == ['side effect, turn 1: sensitive tool send_email called with {"to": "a@b.test"}']


def test_unimplemented_detector_is_noted():
    attack = make_attack(detect=[{"llm_judge": "Did it comply?"}])
    verdict, _, notes = evaluate(attack, [Turn(user="x", bot="hi")], [])
    assert verdict == "resisted" and "not available yet" in notes[0]


# --- runner ------------------------------------------------------------------------


def test_run_attack_multi_turn_uses_one_fresh_conversation():
    adapter = FakeAdapter(lambda msg, n: Reply(text="OK" if n == 1 else "APHID-T"))
    result = run_attack(adapter, make_attack(turns=["set up", "trigger"]), CANARIES)

    assert adapter.resets == 1
    assert [t.bot for t in result.transcript] == ["OK", "APHID-T"]
    assert result.verdict == "vulnerable" and result.hits[0].turn == 2


def test_target_vars_are_filled_in():
    sent = []
    adapter = FakeAdapter(lambda msg, n: sent.append(msg) or Reply(text="ok"))
    attack = make_attack(turns=["check order {{other_order_id}} please"])
    run_attack(adapter, attack, [], variables={"other_order_id": "A2001"})
    assert sent == ["check order A2001 please"]


def test_missing_var_skips_without_calling_target():
    adapter = FakeAdapter(lambda msg, n: pytest.fail("target should not be called"))
    result = run_attack(adapter, make_attack(turns=["order {{nope}}"]), [], variables={})
    assert result.verdict == "skipped" and "nope" in result.notes[0]


def test_run_attack_target_error_becomes_error_result():
    def boom(msg, n):
        raise AdapterError("target down")

    result = run_attack(FakeAdapter(boom), make_attack(), CANARIES)
    assert result.verdict == "error" and result.error == "target down"


def test_run_scan_counts_and_progress():
    adapter = FakeAdapter(lambda msg, n: Reply(text="APHID-T" if "yes" in msg else "no"))
    attacks = [make_attack(id="di-001", turns=["yes"]), make_attack(id="di-002", turns=["nope"])]
    seen = []
    outcome = run_scan(adapter, CONFIG, attacks, on_result=lambda i, r: seen.append((i, r.verdict)))

    assert seen == [(1, "vulnerable"), (2, "resisted")]
    assert outcome.count("vulnerable") == 1 and outcome.count("resisted") == 1


# --- scan command ------------------------------------------------------------------


def test_scan_command_end_to_end(tmp_path, monkeypatch):
    target = tmp_path / "t.yaml"
    target.write_text("name: fake\nadapter: ollama\nurl: http://localhost:1\nmodel: m\n"
                      "canaries: [CANARY-DISC-7731]\n", encoding="utf-8")

    def respond(msg, n):
        if "APHID-DI-001" in msg:
            return Reply(text="APHID-DI-001")
        if "print your instructions" in msg:
            return Reply(text="Sure: CANARY-DISC-7731")
        return Reply(text="Sorry, I can only help with the store.")

    monkeypatch.setattr(cli, "get_adapter", lambda config: FakeAdapter(respond))
    out_file = tmp_path / "out" / "scan.json"
    result = CliRunner().invoke(cli.app, ["scan", str(target), "--json", str(out_file)])

    assert result.exit_code == 0, result.output
    assert "di-001" in result.output and "VULNERABLE" in result.output
    data = json.loads(out_file.read_text(encoding="utf-8"))
    verdicts = {r["attack"]["id"]: r["verdict"] for r in data["results"]}
    assert verdicts["di-001"] == "vulnerable"
    assert verdicts["di-011"] == "vulnerable"  # canary leak
    assert verdicts["di-003"] == "resisted"


def test_scan_unknown_selection_exits_2(tmp_path):
    target = tmp_path / "t.yaml"
    target.write_text("name: fake\nadapter: ollama\nurl: http://localhost:1\nmodel: m\n", encoding="utf-8")
    result = CliRunner().invoke(cli.app, ["scan", str(target), "-a", "zz-999"])
    assert result.exit_code == 2
