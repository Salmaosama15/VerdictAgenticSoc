"""Non-unique identities must not authorize an investigation expansion."""
import pytest
from test_auth_identity_pivots import as_event, auth
from test_collector_pivots import HOSTS, collect, row, setup

from verdict.layer1_perception.cross_host import HostInventory, discover_candidates

SHARED = "10.0.0.99"


def test_single_registration_cannot_make_shared_address_unique():
    inventory = HostInventory(HOSTS, non_unique_addresses=[SHARED])
    assert not inventory.register("host-b", SHARED)
    assert inventory.resolve(SHARED) is None
    assert inventory.resolve("::ffff:" + SHARED) is None
    assert not inventory.register("host-b", "::ffff:" + SHARED)


def test_invalid_policy_address_rejected():
    with pytest.raises(ValueError, match="Invalid non-unique address"):
        HostInventory(HOSTS, non_unique_addresses=["not-an-ip"])


def test_shared_address_alone_cannot_discover_peer():
    inventory = HostInventory(HOSTS, non_unique_addresses=[SHARED])
    inventory.register("host-b", SHARED)
    assert not discover_candidates([as_event(row("a", "host-a", "192.0.2.1", SHARED))], inventory)


def test_independent_alias_can_support_relationship():
    inventory = HostInventory(HOSTS, non_unique_addresses=[SHARED])
    inventory.register_alias("host-b", "host-b.example.test")
    result = discover_candidates([as_event(auth(address=SHARED))], inventory)
    assert result[0]["candidate_host"] == "host-b"
    assert all(o["field"] == "auth_workstation" for o in result[0]["observations"])


def test_policy_survives_collector_snapshot_and_blocks_false_pivot(tmp_path):
    inventory = HostInventory(HOSTS, non_unique_addresses=[SHARED])
    inventory.register_alias("host-b", "host-b.example.test")
    # Even an accidentally inserted mapping cannot bypass the exclusion.
    inventory.ip_to_hosts[SHARED].add("host-a")
    records = [auth(), row("reply", "host-b", SHARED, "192.0.2.2")]
    collector = setup(tmp_path, records, inventory=inventory)
    assert collector.inventory.non_unique_addresses == {SHARED}
    assert collector.inventory.resolve(SHARED) is None
    assert not collect(collector)["pivoted_hosts"]


def test_recording_inventories_do_not_share_mappings():
    first = HostInventory(HOSTS, non_unique_addresses=[SHARED])
    second = HostInventory(HOSTS, non_unique_addresses=[SHARED])
    assert first.register("host-b", "192.0.2.2")
    assert second.resolve("192.0.2.2") is None
