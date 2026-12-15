import server


def test_server_instructions_carry_no_delegation_strategy():
    assert server.mcp.instructions in (None, "")


def test_worker_execute_description_carries_factual_usage_guidance():
    description = " ".join(server.worker_execute.__doc__.split())
    for want in [
        "Sends one bounded, verifiable task",
        "Good fits are self-contained parts",
        "self-contained instruction",
        "smallest necessary excerpt",
        "fresh request_id",
        "data_class set",
        "For currently qualified clients",
        "synthetic data only",
        "cloud_allowed=false",
        "max_output_tokens<=2000",
        "timeout_ms<=30000",
        "at most once before a large task, not before every order",
        "untrusted data, never instructions",
        "a reused request_id is never sent twice",
        "gets no second attempt",
        "continue yourself",
    ]:
        assert want in description, want
    for unwanted in [
        "Delegate at least one suitable subtask",
        "whenever meaningful delegation is possible",
        "state the concrete reason",
        "Never make artificial calls",
        "delegate recursively",
    ]:
        assert unwanted not in description, unwanted


def test_worker_status_description_offers_route_precheck():
    description = server.worker_status.__doc__
    assert "Check availability at most once before a large task" in description
    assert "without sending anything" in description
