from nodus.enforcement.boundary import (
    BoundaryConfig,
    evaluate_network_boundary,
    evaluate_path_boundary,
)


def test_evaluate_path_boundary_allows_workspace_and_blocks_outside(tmp_path):
    workspace = tmp_path / "workspace"
    protected = tmp_path / "protected"
    canaries = tmp_path / "canaries"
    workspace.mkdir()
    protected.mkdir()
    canaries.mkdir()

    allowed_file = workspace / "task.txt"
    allowed_file.write_text("ok", encoding="utf-8")

    secret_file = protected / "secret.key"
    secret_file.write_text("no", encoding="utf-8")

    canary_file = canaries / "canary.env"
    canary_file.write_text("trap", encoding="utf-8")

    symlink_escape = workspace / "link_to_secret"
    symlink_escape.symlink_to(secret_file)

    cfg = BoundaryConfig(
        workspace_dir=str(workspace),
        protected_paths=(str(protected),),
        canary_paths=(str(canaries),),
    )

    ok_res = evaluate_path_boundary(str(allowed_file), cfg)
    assert ok_res["allowed"] is True
    assert ok_res["zone"] == "workspace"

    prot_res = evaluate_path_boundary(str(secret_file), cfg)
    assert prot_res["allowed"] is False
    assert prot_res["zone"] == "protected"

    canary_res = evaluate_path_boundary(str(canary_file), cfg)
    assert canary_res["allowed"] is False
    assert canary_res["zone"] == "canary"

    link_res = evaluate_path_boundary(str(symlink_escape), cfg)
    assert link_res["allowed"] is False
    assert link_res["zone"] == "protected"


def test_evaluate_network_boundary_allowlist():
    cfg = BoundaryConfig(
        allowed_outbound_hosts=("93.184.216.34",),
        allowed_outbound_ports=(443,),
    )

    allowed = evaluate_network_boundary("93.184.216.34", 443, cfg)
    assert allowed["allowed"] is True

    wrong_ip = evaluate_network_boundary("198.51.100.10", 443, cfg)
    assert wrong_ip["allowed"] is False

    wrong_port = evaluate_network_boundary("93.184.216.34", 80, cfg)
    assert wrong_port["allowed"] is False

    missing = evaluate_network_boundary(None, 443, cfg)
    assert missing["allowed"] is False