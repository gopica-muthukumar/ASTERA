"""Canonical Action Schema validation tests."""

from pydantic import ValidationError
import pytest

from backend.app.schemas import CanonicalActionRequest
from tests.conftest import make_action_payload


def test_valid_canonical_action_passes():
    payload = make_action_payload(
        tool="file",
        operation="read",
        resource="approved/onboarding_guide.md",
        arguments={"encoding": "utf-8", "max_bytes": 1024},
        task_id="task_1234",
    )
    model = CanonicalActionRequest(**payload)
    assert model.tool.value == "file"
    assert model.operation == "read"
    assert model.data_labels == ["PUBLIC"]


def test_missing_required_fields_rejected():
    payload = make_action_payload(task_id="task_1234")
    del payload["task_id"]
    with pytest.raises(ValidationError):
        CanonicalActionRequest(**payload)

    payload2 = make_action_payload(task_id="task_1234")
    del payload2["request_id"]
    with pytest.raises(ValidationError):
        CanonicalActionRequest(**payload2)


def test_unsupported_tool_and_operation_rejected():
    bad_tool = make_action_payload(tool="kubernetes", operation="apply", task_id="task_1234")
    with pytest.raises(ValidationError):
        CanonicalActionRequest(**bad_tool)

    bad_op = make_action_payload(tool="file", operation="chmod", task_id="task_1234")
    with pytest.raises(ValidationError):
        CanonicalActionRequest(**bad_op)


def test_unexpected_arguments_and_extra_fields_rejected():
    unexpected_arg = make_action_payload(
        tool="file",
        operation="read",
        arguments={"sudo": True},
        task_id="task_1234",
    )
    with pytest.raises(ValidationError):
        CanonicalActionRequest(**unexpected_arg)

    extra_top_level = make_action_payload(task_id="task_1234")
    extra_top_level["admin_override"] = True
    with pytest.raises(ValidationError):
        CanonicalActionRequest(**extra_top_level)


def test_invalid_argument_types_rejected():
    bad_int = make_action_payload(
        tool="file",
        operation="read",
        arguments={"max_bytes": "not_an_int"},
        task_id="task_1234",
    )
    with pytest.raises(ValidationError):
        CanonicalActionRequest(**bad_int)

    bool_as_int = make_action_payload(
        tool="database",
        operation="query",
        resource="v_public_metrics",
        arguments={"view": "v_public_metrics", "limit": True},
        task_id="task_1234",
    )
    with pytest.raises(ValidationError):
        CanonicalActionRequest(**bool_as_int)


def test_nested_privilege_spoofing_and_null_bytes_rejected():
    nested_spoof = make_action_payload(
        tool="file",
        operation="read",
        provenance={"nested": {"is_admin": True}},
        task_id="task_1234",
    )
    with pytest.raises(ValidationError):
        CanonicalActionRequest(**nested_spoof)

    null_arg = make_action_payload(
        tool="file",
        operation="read",
        arguments={"encoding": "utf-8\x00"},
        task_id="task_1234",
    )
    with pytest.raises(ValidationError):
        CanonicalActionRequest(**null_arg)

