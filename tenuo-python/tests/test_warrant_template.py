"""One parser feeds both Python callers and the CLI."""

import time

import pytest
import yaml

from tenuo import Authorizer, SigningKey, WarrantTemplate
from tenuo.local_cli import main
from tenuo.local_cli.files import DocumentError, keygen


@pytest.fixture
def document():
    return {
        "version": 2,
        "name": "refunds",
        "ttl": "30m",
        "capabilities": {
            "get_order": {"order_id": "A-1001"},
            "refund": {"order_id": "A-1001", "amount_cents": "1..12000"},
        },
    }


def test_a02_template_mints_to_public_holder_and_enforces_arguments(document):
    issuer, holder = SigningKey.generate(), SigningKey.generate()
    warrant = WarrantTemplate(document).mint(issuer, holder.public_key)
    authorizer = Authorizer(trusted_roots=[issuer.public_key])
    arguments = {"order_id": "A-1001", "amount_cents": 6000}
    authorizer.check_chain(
        [warrant], "refund", arguments, bytes(warrant.sign(holder, "refund", arguments, int(time.time())))
    )
    for changed in ({"order_id": "OTHER", "amount_cents": 6000}, {"order_id": "A-1001", "amount_cents": 12001}):
        with pytest.raises(Exception):
            authorizer.check_chain(
                [warrant], "refund", changed, bytes(warrant.sign(holder, "refund", changed, int(time.time())))
            )


def test_a05_conditional_gate_uses_signed_core_exempt_semantics(tmp_path, document):
    _, public, _ = keygen(tmp_path / "support")
    document["approvals"] = {
        "keys": [public.name],
        "required": {
            "refund": {"unless": {"amount_cents": "1..5000"}},
        },
    }
    path = tmp_path / "refunds.yaml"
    path.write_text(yaml.safe_dump(document))
    template = WarrantTemplate.load(path)
    warrant = template.mint(SigningKey.generate(), SigningKey.generate().public_key)
    assert not warrant.approval_requirement("refund", {"order_id": "A-1001", "amount_cents": 5000}).requires_approval()
    assert warrant.approval_requirement("refund", {"order_id": "A-1001", "amount_cents": 5001}).requires_approval()
    assert len(warrant.required_approvers()) == 1 and warrant.approval_threshold() == 1


def test_whole_tool_gate(tmp_path, document):
    _, public, _ = keygen(tmp_path / "approver")
    document["approvals"] = {"keys": [str(public)], "required": {"refund": "always"}}
    warrant = WarrantTemplate(document).mint(SigningKey.generate(), SigningKey.generate().public_key)
    assert warrant.approval_requirement("refund", {"order_id": "A-1001", "amount_cents": 1}).requires_approval()


@pytest.mark.parametrize(
    "value",
    [
        "1..5",
        "..5",
        "1..",
        {"range": {"min": 1, "max": 5}},
        {"exact": "any"},
        ["one", "two"],
        "any",
        {"subpath": "/data"},
        5,
        1.5,
        True,
        False,
        [1, 2],
        [True, "a", 3],
        {"exact": 5},
        {"optional": 5},
    ],
)
def test_supported_constraint_forms(document, value):
    document["capabilities"] = {"tool": {"arg": value}}
    WarrantTemplate(document).mint(SigningKey.generate(), SigningKey.generate().public_key)


@pytest.mark.parametrize(
    "value",
    [
        None,
        2**54,
        float("inf"),
        [],
        [1, None],
        {"exact": None},
        {"exact": 2**54},
        10**400,
        {"exact": 10**400},
        [1, 10**400],
        {"range": {"min": 10**400}},
        {"range": {"min": 5, "max": 1}},
        {"range": {"min": float("nan")}},
        {"range": {"min": 2**54}},
        {"wildcard": False},
        {"subpath": "relative"},
        {"typo": "value"},
    ],
)
def test_invalid_constraints_refused(document, value):
    document["capabilities"] = {"tool": {"arg": value}}
    with pytest.raises(DocumentError):
        WarrantTemplate(document)


@pytest.mark.parametrize(
    "update",
    [
        {"version": True},
        {"ttl": "0m"},
        {"unknown": True},
        {"kind": "warrant-request"},
        {"holder": "agent"},
        {"capabilities": {}},
        {"capabilities": {"tool": None}},
    ],
)
def test_invalid_document_refused(document, update):
    document.update(update)
    with pytest.raises(DocumentError):
        WarrantTemplate(document)


def test_python_template_constructor_rejects_non_string_argument_names(document):
    document["capabilities"] = {"refund": {1: "any"}}
    with pytest.raises(DocumentError, match="nonempty strings"):
        WarrantTemplate(document)


def test_a03_ad_hoc_request_is_not_authority(document):
    document.update(kind="warrant-request", holder="agent", reason="Resolve order A-1001")
    template = WarrantTemplate(document)
    document["capabilities"].clear()
    snapshot = template.document
    snapshot["capabilities"].clear()
    assert template.document["capabilities"]


def test_template_commands_work_without_initialized_workspace(tmp_path, capsys):
    path = tmp_path / "order.yaml"
    assert main(["template", "new", "--out", str(path)]) == 0
    assert main(["--json", "template", "validate", "--file", str(path)]) == 0
    assert main(["template", "show", "--file", str(path), "--expanded"]) == 0
    assert "signed: false" in capsys.readouterr().out
    assert main(["template", "new", "--out", str(path)]) == 1


def test_a_bare_number_or_boolean_is_that_exact_value(document):
    document["capabilities"] = {"tool": {"count": 5, "dry_run": True, "label": "5", "level": [1, 2]}}
    key = SigningKey.generate()
    warrant = WarrantTemplate(document).mint(key, key.public_key)

    def allowed(**change):
        call = {"count": 5, "dry_run": True, "label": "5", "level": 1, **change}
        return warrant.check_constraints("tool", call) is None

    assert allowed() and allowed(count=5.0) and allowed(level=2)
    # A number is not the string that looks like it, and true is not 1.
    assert not allowed(count="5") and not allowed(count=6) and not allowed(count=True)
    assert not allowed(dry_run=False) and not allowed(dry_run=1) and not allowed(dry_run="true")
    assert not allowed(label=5) and not allowed(level=3) and not allowed(level="1")


def test_only_plain_numbers_and_true_false_are_typed_in_yaml(tmp_path):
    path = tmp_path / "t.yaml"
    path.write_text(
        "version: 2\nttl: 30m\ncapabilities:\n  tool:\n"
        "    country: NO\n    answer: yes\n    code: 0123\n    day: 2026-01-01\n    big: 1_000\n"
        "    sci: 1e3\n    count: 5\n    ratio: 0.5\n    flag: true\n    quoted: \"5\"\n"
    )
    arguments = WarrantTemplate.load(path).document["capabilities"]["tool"]
    assert arguments == {
        "country": "NO",
        "answer": "yes",
        "code": "0123",
        "day": "2026-01-01",
        "big": "1_000",
        "sci": "1e3",
        "count": 5,
        "ratio": 0.5,
        "flag": True,
        "quoted": "5",
    }
    assert type(arguments["count"]) is int and arguments["flag"] is True


@pytest.mark.parametrize("value", [1e-07, 0.5, 1e15, 123456789.123, -2.5e-10, 100.0, 5, -3, True, False])
def test_a_number_written_by_this_library_reads_back_as_that_number(value, tmp_path):
    path = tmp_path / "t.yaml"
    path.write_text(yaml.safe_dump({"version": 2, "ttl": "30m", "capabilities": {"tool": {"arg": value}}}))
    read = WarrantTemplate.load(path).document["capabilities"]["tool"]["arg"]
    assert read == value and type(read) is type(value)


def test_an_exponent_without_a_decimal_point_stays_text(tmp_path):
    path = tmp_path / "t.yaml"
    path.write_text("version: 2\nttl: 30m\ncapabilities:\n  tool:\n    commit: 1234e56\n    short: 1e3\n")
    assert WarrantTemplate.load(path).document["capabilities"]["tool"] == {"commit": "1234e56", "short": "1e3"}


def test_errors_name_the_argument_and_the_line(document, tmp_path):
    document["capabilities"] = {"refund": {"order_id": "A-1", "amount": {"range": {"min": 5, "max": 1}}}}
    with pytest.raises(DocumentError, match=r"^capabilities\.refund\.amount: range min must not exceed max$"):
        WarrantTemplate(document)

    path = tmp_path / "bad.yaml"
    path.write_text("version: 2\nttl: 30m\ncapabilities:\n  tool: [unclosed\n")
    with pytest.raises(DocumentError, match=r"invalid YAML at line \d+$"):
        WarrantTemplate.load(path)
