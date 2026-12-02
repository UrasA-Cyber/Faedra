import pytest
from core.enterprise_store import LocalEnterpriseStore
from core.tenancy import TenantAccessError


def test_local_store_requires_membership_and_separates_tenants(tmp_path):
    store = LocalEnterpriseStore(tmp_path / "store.sqlite")
    store.provision_membership("analyst", "tenant-a", "analyst")
    store.provision_membership("viewer", "tenant-a", "viewer")
    store.provision_membership("analyst", "tenant-b", "analyst")
    store.put_asset("analyst", "tenant-a", "asset-1", {"name":"owned-a"})
    store.put_asset("analyst", "tenant-b", "asset-1", {"name":"owned-b"})
    assert store.get_assets("analyst", "tenant-a") == [{"name":"owned-a"}]
    assert store.get_assets("analyst", "tenant-b") == [{"name":"owned-b"}]
    with pytest.raises(TenantAccessError):
        store.put_asset("unknown", "tenant-a", "asset-2", {})
    with pytest.raises(TenantAccessError):
        store.put_asset("viewer", "tenant-a", "asset-2", {})
    assert store.audit("analyst", "tenant-a")
