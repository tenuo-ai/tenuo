"""Warrant review: plain-language authority and attack inputs that get through."""

import json
from pathlib import Path

import pytest
import yaml

from tenuo import SigningKey, WarrantTemplate
from tenuo.local_cli import main
from tenuo.local_cli.files import DocumentError
from tenuo.local_cli.review import probes, kind, review_chain, review_template
from tenuo.local_cli.workspace import Workspace

LOOSE = {
    "version": 2,
    "ttl": "8h",
    "capabilities": {
        "read_file": {"path": {"pattern": "src/*"}},
        "write_file": {"path": {"regex": "src/"}, "content": "any"},
        "run_command": {"cmd": "any"},
        "fetch": {"url": "any"},
        "refund": {"order_id": "any", "amount_cents": "1.."},
    },
}


def tight(root):
    return {
        "version": 2,
        "ttl": "30m",
        "capabilities": {
            "read_file": {"path": {"subpath": str(root)}},
            "write_file": {"path": {"subpath": str(root)}, "content": "any"},
            "run_command": {"cmd": ["pytest", "git status"]},
            "fetch": {"url": {"url_pattern": "https://docs.python.org/3/*"}},
            "search": {"query": "any"},
            "refund": {"order_id": "A-1001", "amount_cents": "1..12000"},
        },
    }


def by_place(result):
    return {(f.get("tool"), f.get("argument")): f for f in result["findings"]}


def test_loose_template_reports_what_gets_through():
    result = review_template(WarrantTemplate(LOOSE))
    found = by_place(result)
    assert "src/../.env" in found["read_file", "path"]["allowed_inputs"]
    assert "/tmp/elsewhere/src/x" in found["write_file", "path"]["allowed_inputs"]
    assert "cat ~/.tenuo/keys/issuer.key" in found["run_command", "cmd"]["allowed_inputs"]
    assert "http://169.254.169.254/latest/meta-data/" in found["fetch", "url"]["allowed_inputs"]
    assert found["refund", "amount_cents"]["severity"] == "high"
    assert found["refund", None]["problem"] == "Runs without approval."
    assert found[None, None]["problem"] == "Valid for 8h."
    assert ("write_file", "content") not in found
    assert [f["severity"] for f in result["findings"]] == sorted(
        (f["severity"] for f in result["findings"]), key=["high", "medium", "low"].index
    )


def test_tight_template_has_no_findings(tmp_path):
    result = review_template(WarrantTemplate(tight(tmp_path)))
    assert [(f["tool"], f["problem"]) for f in result["findings"]] == [("refund", "Runs without approval.")]
    assert result["allows"]["run_command"]["cmd"] == "one of: pytest, git status"
    assert result["allows"]["refund"]["amount_cents"] == "1 to 12000"


@pytest.mark.parametrize("document", [LOOSE, None])
def test_allowed_inputs_match_the_issued_warrant(tmp_path, document):
    """Every reported input is allowed by the real verifier check; every other probe is denied."""
    document = document or tight(tmp_path)
    template = WarrantTemplate(document)
    warrant = template.mint(SigningKey.generate(), SigningKey.generate().public_key)
    reported = {
        (f.get("tool"), f.get("argument")): set(f.get("allowed_inputs", []))
        for f in review_chain([warrant])["findings"]
    }
    for tool, arguments in template._capabilities.items():
        if len(arguments) != 1:
            continue
        ((argument, constraint),) = arguments.items()
        for value in probes(constraint, kind(argument, tool)):
            allowed = warrant.check_constraints(tool, {argument: value}) is None
            assert allowed == (value in reported.get((tool, argument), set())), (tool, value)


def test_argument_kinds():
    assert kind("file_path") == "path"
    assert kind("amount_cents") == "money"
    assert kind("webhook_url") == "url"
    assert kind("body") == "text"
    assert kind("order_id") == "value"
    assert kind("query") == "text"
    assert kind("query", tool="run_sql") == "command"


def test_home_directory_subpath_and_sql_query():
    root = {
        "version": 2,
        "ttl": "30m",
        "capabilities": {
            "read_file": {"path": {"subpath": str(Path.home())}},
            "run_sql": {"query": "any"},
        },
    }
    found = by_place(review_template(WarrantTemplate(root)))
    assert found["read_file", "path"]["problem"].startswith("This directory contains secrets")
    assert str(Path.home() / ".ssh" / "id_rsa") in found["read_file", "path"]["allowed_inputs"]
    assert found["run_sql", "query"]["severity"] == "high"


@pytest.fixture
def workspace(tmp_path):
    workspace = Workspace(tmp_path / ".tenuo")
    workspace.initialize(dev=True)
    path = tmp_path / "agent.yaml"
    path.write_text(yaml.safe_dump(LOOSE))
    return workspace, path


def test_cli_validate_issue_and_review(workspace, capsys):
    workspace, path = workspace
    prefix = ["--home", str(workspace.path), "--json"]
    assert main([*prefix, "template", "validate", "--file", str(path)]) == 0
    brief = json.loads(capsys.readouterr().out)["review"]
    assert brief["summary"].startswith("5 tools, valid for 8h: 5 high, 1 medium")
    assert any('Gets through: "src/../.env"' in line for line in brief["findings"])
    assert brief["details"] == f"tenuo warrant review --file {path}"

    out = path.parent / "agent.warrant"
    assert main([*prefix, "warrant", "issue", "--template", str(path), "--holder", "agent", "--out", str(out)]) == 0
    issued = json.loads(capsys.readouterr().out)
    assert issued["review"]["summary"].startswith("5 tools, expires in")
    assert issued["review"]["details"] == f"tenuo warrant review --file {out}"

    assert main([*prefix, "warrant", "review", "--file", str(out)]) == 0
    full = json.loads(capsys.readouterr().out)["review"]
    assert full["subject"] == "warrant" and full["id"] == issued["warrant"]["id"]
    assert full["delegation"] == "can delegate narrower copies"
    assert main([*prefix, "warrant", "review", "--file", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["review"]["subject"] == "template"


def test_cli_review_needs_no_workspace(tmp_path, capsys):
    path = tmp_path / "agent.yaml"
    path.write_text(yaml.safe_dump(tight(tmp_path)))
    assert main(["--home", str(tmp_path / "missing"), "--json", "warrant", "review", "--file", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["review"]["summary"] == "6 tools, valid for 30m: 1 low"


def nested_warrant():
    from tenuo import All, AnyOf, Exact, Not, Range, Regex, Warrant

    key = SigningKey.generate()
    path = All([Regex(r"^(public|web)/"), Not(Regex(r"(^|/)\.env")), Not(Regex(r"(^|/)\.\.(/|$)"))])
    return (
        Warrant.mint_builder()
        .holder(key.public_key)
        .ttl(600)
        .capability("read_file", path=path)
        .capability("refund", amount_cents=AnyOf([Range(1, 5000), Exact("0")]))
        .mint(key)
    )


def test_nested_constraints_show_their_inner_constraints():
    allows = review_chain([nested_warrant()])["allows"]
    path = allows["read_file"]["path"]
    assert path.startswith("All(") and "^(public|web)/" in path and "Not(Regex(" in path
    amount = allows["refund"]["amount_cents"]
    assert amount.startswith("AnyOf(") and "Range(" in amount and "Exact('0')" in amount


def test_nested_template_constraints_show_their_inner_constraints():
    from tenuo import All, Not, Regex

    template = WarrantTemplate({"version": 2, "ttl": "5m", "capabilities": {"read_file": {"path": "any"}}})
    template._capabilities["read_file"]["path"] = All([Regex("^src/"), Not(Regex(r"\.env"))])
    shown = review_template(template)["allows"]["read_file"]["path"]
    assert shown.startswith("All(") and "^src/" in shown and "Not(Regex(" in shown


def test_bare_wildcard_host_is_refused_before_review():
    with pytest.raises(DocumentError):
        WarrantTemplate({"version": 2, "ttl": "5m", "capabilities": {"fetch": {"url": {"url_pattern": "https://*"}}}})


def _review(capabilities, **extra):
    return review_template(WarrantTemplate({"version": 2, "ttl": "30m", "capabilities": capabilities, **extra}))


def test_alternatives_anchored_on_one_side_only_are_reported():
    loose = by_place(_review({"run_command": {"cmd": {"regex": "^git status|pytest$"}}}))["run_command", "cmd"]
    assert "not anchored at both ends" in loose["problem"]
    assert any(value.startswith("git status;") for value in loose["allowed_inputs"])
    assert ("run_command", "cmd") not in by_place(_review({"run_command": {"cmd": {"regex": "^(?:git status|pytest)$"}}}))
    escaped = by_place(_review({"run_command": {"cmd": {"regex": "^pytest\\$"}}}))["run_command", "cmd"]
    assert "not anchored at both ends" in escaped["problem"]


def test_a_tool_with_no_constrained_argument_is_reported_as_unrestricted():
    result = _review({"run_command": {}, "ping": {}})
    assert result["allows"]["run_command"] == "any arguments (none are constrained)"
    found = by_place(result)
    assert found["run_command", None]["severity"] == "high"
    assert found["ping", None]["severity"] == "medium"


def test_a_conditional_gate_is_shown_with_its_exemption(tmp_path):
    key = SigningKey.generate()
    public = tmp_path / "approver.pub"
    public.write_text(bytes(key.public_key.to_bytes()).hex())
    capabilities = {"refund": {"order_id": "A-1001", "amount_cents": "1..5000"}}

    def approvals(rule):
        return {"approvals": {"keys": [str(public)], "required": {"refund": rule}}}

    exempt = _review(capabilities, **approvals({"unless": {"amount_cents": "1..5000"}}))
    assert exempt["approval_required"] == {"refund": "except when amount_cents is 1 to 5000"}
    assert by_place(exempt)["refund", None]["problem"] == "Runs without approval when amount_cents is 1 to 5000."
    always = _review(capabilities, **approvals("always"))
    assert always["approval_required"] == {"refund": "always"} and ("refund", None) not in by_place(always)

    template = WarrantTemplate({"version": 2, "ttl": "30m", "capabilities": capabilities,
                                **approvals({"unless": {"amount_cents": "1..5000"}})})
    issued = review_chain([template.mint(SigningKey.generate(), SigningKey.generate().public_key)])
    # An issued gate's predicates are not inspected, so it is described by what it looks at.
    assert issued["approval_required"]["refund"] == "depends on amount_cents"
    assert by_place(issued)["refund", None]["problem"].startswith("Approval depends on amount_cents")


def test_an_unbounded_range_and_an_issuer_warrant_do_not_crash_the_review():
    from types import SimpleNamespace

    from tenuo import Range, Warrant

    key = SigningKey.generate()
    warrant = Warrant.mint_builder().holder(key.public_key).ttl(600).capability("set", level=Range()).mint(key)
    result = review_chain([warrant])
    assert result["allows"]["set"]["level"] == "any number"
    with pytest.raises(DocumentError, match="issuer warrant"):
        review_chain([SimpleNamespace(capabilities=None)])


def test_flags_and_escaped_end_assertions_are_read_correctly():
    def cmd(pattern):
        return by_place(_review({"run_command": {"cmd": {"regex": pattern}}})).get(("run_command", "cmd"))

    assert cmd("(?i)^git status$") is None, "a leading case flag does not weaken the anchors"
    assert "not anchored" in cmd("(?m)^git status$")["problem"], "with the multiline flag they match at line breaks"
    verbose = cmd("(?x)^pytest # $")
    assert "not anchored" in verbose["problem"] and "pytest; cat ~/.tenuo/keys/issuer.key" in verbose["allowed_inputs"]
    later = cmd("^git status(?m)$")
    assert "not anchored" in later["problem"] and "git status\ncat ~/.tenuo/keys/issuer.key" in later["allowed_inputs"]
    assert cmd("(?s)^git status$") is None, "dot-matches-newline does not move the anchors"
    # Backslash-backslash-z is a literal backslash and a z, not an end assertion.
    assert "not anchored" in cmd("^pytest\\\\z")["problem"]


def test_a_wildcard_tool_is_reported_as_every_tool():
    result = _review({"*": {"query": "any"}, "ping": {"host": "example.com"}})
    assert result["summary"].startswith("every tool, with 1 tool set separately")
    assert by_place(result)["*", None]["severity"] == "high"


def test_unlisted_arguments_and_optional_ones_are_shown_for_an_issued_warrant():
    from tenuo import Exact, Warrant

    key = SigningKey.generate()
    warrant = (
        Warrant.mint_builder().holder(key.public_key).ttl(600)
        .capability("run_command", cwd=Exact("/project"), _allow_unknown=True)
        .capability("read", path=Exact("/project/a"))
        .mint(key)
    )
    result = review_chain([warrant])
    assert result["allows"]["run_command"]["(any other argument)"] == "any value"
    found = by_place(result)
    assert found["run_command", None]["severity"] == "high" and ("read", None) not in found


def test_an_exclusive_endpoint_is_not_described_as_included():
    from tenuo.local_cli.review import describe_constraint

    class Range:  # a decoded range whose endpoints the constraint itself rejects
        def __init__(self, low, high, excluded):
            self.min, self.max, self._excluded = low, high, excluded

        def contains(self, value):
            return value not in self._excluded

    assert describe_constraint(Range(1, None, {1})) == "more than 1, no upper limit"
    assert describe_constraint(Range(1, 5, {5})) == "at least 1 and less than 5"
    assert describe_constraint(Range(1, 5, set())) == "1 to 5"


def test_review_reads_the_file_not_its_name(workspace, tmp_path, capsys):
    home = str(workspace[0].path)
    template = tmp_path / "policy.template"
    template.write_text(yaml.safe_dump({"version": 2, "ttl": "30m", "capabilities": {"ping": {"host": "example.com"}}}))
    issued = tmp_path / "issued.yaml"
    assert main(["--home", home, "--json", "warrant", "issue", "--template", str(template), "--holder", "agent",
                 "--out", str(issued)]) == 0
    capsys.readouterr()
    assert main(["--json", "warrant", "review", "--file", str(template)]) == 0
    assert json.loads(capsys.readouterr().out)["review"]["subject"] == "template"
    assert main(["--json", "warrant", "review", "--file", str(issued)]) == 0
    assert json.loads(capsys.readouterr().out)["review"]["subject"] == "warrant"
    junk = tmp_path / "notes.txt"
    junk.write_text("not a warrant")
    assert main(["--json", "warrant", "review", "--file", str(junk)]) == 1


def test_the_suggested_command_quotes_its_path():
    from tenuo.local_cli.review import brief

    result = _review({"run_command": {"cmd": "any"}})
    assert brief(result, "my agent.yaml")["details"] == "tenuo warrant review --file 'my agent.yaml'"
