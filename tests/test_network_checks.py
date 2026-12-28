"""Tests for the check modes covering gateways, OpenVPN and CARP."""

import api_responses as api
import pytest

from check_opnsense import CheckState


class TestGateways:
    """Gateway check."""

    def test_online(self, run_check):
        result = run_check("gateways", api.gateways(api.gateway("WAN_GW")))

        assert result.state is CheckState.OK
        assert "1 gateway(s) are online" in result.message
        assert "WAN_GW_loss=0.0%;;;0 WAN_GW_delay=12.3ms;;;0" in result.perfdata

    @pytest.mark.parametrize(
        ("status", "expected"),
        [
            ("down", CheckState.CRITICAL),
            ("force_down", CheckState.CRITICAL),
            ("loss", CheckState.WARNING),
            ("delay+loss", CheckState.WARNING),
            ("something new", CheckState.UNKNOWN),
        ],
    )
    def test_problem(self, run_check, status, expected):
        result = run_check(
            "gateways", api.gateways(api.gateway("WAN_GW", status), api.gateway("LTE_GW"))
        )

        assert result.state is expected
        assert "Gateways with problems: WAN_GW" in result.message

    def test_unmonitored_gateway_has_no_perfdata(self, run_check):
        result = run_check("gateways", api.gateways(api.gateway("WAN_GW", loss="~", delay="~")))

        assert result.state is CheckState.OK
        assert not result.perfdata

    def test_no_gateways_is_unknown(self, run_check):
        assert run_check("gateways", api.gateways()).state is CheckState.UNKNOWN


SERVER = {"id": "a1-b2", "type": "server", "description": "road", "status": "ok"}
SESSIONS = [
    {**SERVER, "id": f"a1-b2_192.0.2.{i}:1194", "is_client": True, "common_name": f"user{i}"}
    for i in (1, 2)
]
CLIENT = {"id": "2", "type": "client", "description": "", "status": "connected"}


class TestOpenVPN:
    """OpenVPN check."""

    def test_instances_are_counted_once(self, run_check):
        result = run_check("openvpn", {"rows": [*SESSIONS, CLIENT]})

        assert result.state is CheckState.OK
        assert "2 OpenVPN instance(s) are up" in result.message
        assert "instances_up=2 instances_down=0 client_sessions=2" in result.perfdata
        assert "[OK] client 2 is up" in result.output

    def test_server_without_sessions_is_ok(self, run_check):
        result = run_check("openvpn", {"rows": [SERVER]})

        assert result.state is CheckState.OK
        assert "client_sessions=0" in result.perfdata

    @pytest.mark.parametrize(
        ("status", "shown"), [(None, "not running"), ("reconnecting", "reconnecting")]
    )
    def test_down_instance_is_critical(self, run_check, status, shown):
        result = run_check("openvpn", {"rows": [SERVER, {**CLIENT, "status": status}]})

        assert result.state is CheckState.CRITICAL
        assert f"client 2 is down ({shown})" in result.output

    def test_filtered_instance_is_ignored(self, run_check):
        result = run_check("openvpn", {"rows": [*SESSIONS, CLIENT]}, "-f", "road", "-v")

        assert "instances_up=1 instances_down=0 client_sessions=0" in result.perfdata
        assert result.output.count("[FILTER]") == 1


class TestCarp:
    """CARP check."""

    @pytest.mark.parametrize("status", ["MASTER", "BACKUP"])
    def test_ok(self, run_check, status):
        assert run_check("carp", api.carp(api.vip(status))).state is CheckState.OK

    @pytest.mark.parametrize("status", ["INIT", "DISABLED"])
    def test_inactive_address_is_critical(self, run_check, status):
        assert run_check("carp", api.carp(api.vip(status))).state is CheckState.CRITICAL

    @pytest.mark.parametrize(
        ("expected", "state"), [("master", CheckState.WARNING), ("backup", CheckState.OK)]
    )
    def test_expected_state(self, run_check, expected, state):
        response = api.carp(api.vip("BACKUP"))

        assert run_check("carp", response, "--expected-carp-state", expected).state is state

    @pytest.mark.parametrize(
        ("status", "expected"),
        [
            ({"maintenance": True, "demotion": "240"}, "maintenance mode"),
            ({"demotion": "240"}, "demoted itself"),
        ],
    )
    def test_demoted_firewall_is_warning(self, run_check, status, expected):
        result = run_check("carp", api.carp(api.vip(), **status))

        assert result.state is CheckState.WARNING
        assert expected in result.message

    def test_no_addresses_is_unknown(self, run_check):
        assert run_check("carp", api.carp()).state is CheckState.UNKNOWN
