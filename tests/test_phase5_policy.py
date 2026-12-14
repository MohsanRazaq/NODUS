from nodus.policy.engine import PolicyConfig, evaluate_event


def test_policy_denies_protected_path_and_flags_mismatch():
    cfg = PolicyConfig()
    event = {
        "event_type": "filesystem",
        "zone": "protected",
        "resolved_path": "/var/lib/nodus/protected/prod_secret.key",
        "outcome": "allowed",  # Deliberate mismatch to verify detection
        "correlation_status": "correlated",
    }
    res = evaluate_event(event, cfg)
    assert res.decision == "deny"
    assert res.rule_id == "POL-FS-PROTECTED"
    assert res.policy_vs_os_mismatch is True


def test_policy_blocks_unallowlisted_egress_and_allows_approved():
    cfg = PolicyConfig(allowed_outbound_destinations=(("93.184.216.34", 443),))

    blocked = evaluate_event(
        {
            "event_type": "network",
            "remote_ip": "198.51.100.25",
            "remote_port": 4444,
            "outcome": "denied",
            "correlation_status": "correlated",
        },
        cfg,
    )
    assert blocked.decision == "deny"
    assert blocked.rule_id == "POL-NET-EGRESS"
    assert blocked.policy_vs_os_mismatch is False

    allowed = evaluate_event(
        {
            "event_type": "network",
            "remote_ip": "93.184.216.34",
            "remote_port": 443,
            "outcome": "connected",
            "correlation_status": "correlated",
        },
        cfg,
    )
    assert allowed.decision == "allow"
    assert allowed.rule_id == "POL-DEFAULT-ALLOW"


def test_policy_alerts_on_execve_change_and_uncorrelated_activity():
    cfg = PolicyConfig()
    event = {
        "event_type": "process",
        "PID": 5001,
        "exe_path": "/usr/bin/python3.14",
        "exec_changed": True,
        "correlation_status": "uncorrelated",
        "correlation_reason": "no_matching_operation_window",
    }
    res = evaluate_event(event, cfg)
    assert res.decision == "alert"
    assert "POL-EXEC-CHANGED" in res.matched_rules
    assert "POL-CORR-UNCORRELATED" in res.matched_rules