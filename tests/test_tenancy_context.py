import pytest

from core.tenancy import TenantAccessError, assert_tenant_match, current_tenant_id, tenant_context


def test_member_can_enter_tenant_context_and_match_record():
    memberships = {("alice", "org-a")}
    with tenant_context("org-a", subject="alice", memberships=memberships):
        assert current_tenant_id() == "org-a"
        assert_tenant_match("org-a")


def test_non_member_is_denied_before_context_is_established():
    with pytest.raises(TenantAccessError):
        with tenant_context("org-a", subject="bob", memberships={("alice", "org-a")}) as tenant:
            assert tenant == "org-a"


def test_cross_tenant_record_match_is_denied():
    with tenant_context("org-a", subject="alice", memberships={("alice", "org-a"), ("alice", "org-b")}):
        with pytest.raises(TenantAccessError):
            assert_tenant_match("org-b")


def test_tenant_context_resets_after_exception():
    with pytest.raises(RuntimeError):
        with tenant_context("org-a", subject="alice", memberships={("alice", "org-a")}):
            raise RuntimeError("test")
    with pytest.raises(TenantAccessError):
        current_tenant_id()


def test_nested_context_restores_outer_tenant():
    memberships = {("alice", "org-a"), ("alice", "org-b")}
    with tenant_context("org-a", subject="alice", memberships=memberships):
        with tenant_context("org-b", subject="alice", memberships=memberships):
            assert current_tenant_id() == "org-b"
        assert current_tenant_id() == "org-a"
