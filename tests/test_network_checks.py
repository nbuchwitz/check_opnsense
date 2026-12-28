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
