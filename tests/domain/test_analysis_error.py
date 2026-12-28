from __future__ import annotations

from rea_mcp.domain.analysis_error import (
    AnalysisCancelledError,
    AnalysisCapabilityUnavailableError,
    AnalysisInputError,
    ArtifactChangedError,
    project_analysis_error,
)


def test_error_projection_retry_and_failure_kind() -> None:
    invalid = project_analysis_error(AnalysisInputError(operation="x", message="bad"))["error"]
    assert invalid["failure_kind"] == "invalid_request"
    assert invalid["retry_class"] == "none"
    missing = project_analysis_error(
        AnalysisCapabilityUnavailableError(operation="x", provider_id="p", reason="missing")
    )["error"]
    assert missing["failure_kind"] == "provider_unavailable"
    assert missing["retry_class"] == "none"
    cancelled = project_analysis_error(AnalysisCancelledError(operation="x"))["error"]
    assert cancelled["failure_kind"] == "cancelled"
    assert cancelled["retry_class"] == "retry"
    changed = project_analysis_error(ArtifactChangedError(path="x"))["error"]
    assert changed["failure_kind"] == "artifact_changed"
    assert changed["retry_class"] == "backoff"
