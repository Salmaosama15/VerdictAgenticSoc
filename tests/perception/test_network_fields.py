
"""Tests for network telemetry field extraction."""

import pytest

from verdict.layer1_perception.query_tools import extract_field


def values(payload, field):

    return {
        str(value).lower()
        for value in extract_field(payload, field)
    }


@pytest.mark.parametrize("payload", [
    {
        "data": {
            "src_port": 50000,
            "dest_port": 53,
            "proto": "UDP",
        }
    },
    {
        "data": {
            "win": {
                "eventdata": {
                    "sourcePort": "50000",
                    "destinationPort": "53",
                    "protocol": "udp",
                }
            }
        }
    },
])
def test_network_fields(payload):

    assert values(payload, "net_src_port") == {"50000"}

    assert values(payload, "net_dst_port") == {"53"}

    assert values(payload, "net_protocol") == {"udp"}


def test_application_protocol():

    payload = {
        "data": {
            "app_proto": "dns",
            "event_type": "flow",
        }
    }

    assert values(payload, "net_app_proto") == {"dns"}

    assert values(payload, "event_type") == {"flow"}


def test_missing_network_fields():

    payload = {"data": {}}

    for field in (
        "net_src_port",
        "net_dst_port",
        "net_protocol",
        "net_app_proto",
    ):
        assert extract_field(payload, field) == []
