"""Tests for the check modes covering interfaces, services and tunnels."""

import api_responses as api
import pytest

from check_opnsense import CheckState


class TestInterfaces:
    """Physical interface check."""

    def test_all_up(self, run_check):
        result = run_check("interfaces", api.interfaces(api.interface("em0")))

        assert result.state is CheckState.OK
        assert "1 interface(s) are up" in result.message
        assert "interfaces_up=1" in result.perfdata
        assert "interfaces_down=0" in result.perfdata

    def test_down_interface_is_critical(self, run_check):
        result = run_check("interfaces", api.interfaces(api.interface("em0", status="down")))

        assert result.state is CheckState.CRITICAL
        assert "1 interface(s) are down" in result.message

    def test_down_interface_is_not_masked_by_later_up_interface(self, run_check):
        """The result must not depend on the order the API returns interfaces in."""
        result = run_check(
            "interfaces",
            api.interfaces(
                api.interface("em0", status="down"),
                api.interface("em1", status="up"),
            ),
        )

        assert result.state is CheckState.CRITICAL

    def test_disabled_interfaces_are_ignored(self, run_check):
        result = run_check(
            "interfaces",
            api.interfaces(
                api.interface("em0"),
                api.interface("em1", status="down", enabled=False),
            ),
        )

        assert result.state is CheckState.OK

    def test_no_interfaces_is_unknown(self, run_check):
        """An empty interface list means the API told us nothing, not that all is well."""
        result = run_check("interfaces", api.interfaces())

        assert result.state is CheckState.UNKNOWN
        assert "No interfaces found" in result.message

    def test_all_interfaces_filtered_is_unknown(self, run_check):
        result = run_check("interfaces", api.interfaces(api.interface("em0")), "-f", "em0")

        assert result.state is CheckState.UNKNOWN
        assert "No interfaces found" in result.message

    def test_filter_by_description(self, run_check):
        row = {**api.interface("em1", status="down"), "description": "LAB", "identifier": "opt1"}
        rows = api.interfaces(api.interface("em0"), row)

        assert "em1 (LAB) is down" in run_check("interfaces", rows).output
        assert run_check("interfaces", rows, "-f", "LAB").state is CheckState.OK

    def test_associated_wireless_interface_is_up(self, run_check):
        result = run_check("interfaces", api.interfaces(api.interface("ath0", "associated")))

        assert result.state is CheckState.OK

    def test_down_interface_is_listed_once(self, run_check):
        result = run_check("interfaces", api.interfaces(api.interface("em0", status="down")))

        assert result.output.count("em0") == 1

    def test_filtered_interface_is_ignored(self, run_check):
        result = run_check(
            "interfaces",
            api.interfaces(
                api.interface("em0"),
                api.interface("em1", status="down"),
            ),
            "-f",
            "em1",
        )

        assert result.state is CheckState.OK


class TestServices:
    """Service check."""

    def test_all_running(self, run_check):
        result = run_check("services", api.services(api.service("unbound")))

        assert result.state is CheckState.OK
        assert "All 1 configured service(s) are running" in result.message
        assert "services_running=1" in result.perfdata

    def test_stopped_service_is_critical(self, run_check):
        result = run_check(
            "services",
            api.services(api.service("unbound"), api.service("dhcpd", running=False)),
        )

        assert result.state is CheckState.CRITICAL
        assert "1 service(s) stopped" in result.message

    def test_filtered_service_is_ignored(self, run_check):
        result = run_check(
            "services",
            api.services(api.service("unbound"), api.service("dhcpd", running=False)),
            "-f",
            "dhcpd",
        )

        assert result.state is CheckState.OK

    @pytest.mark.parametrize("response", [{}, api.services()])
    def test_no_services_is_unknown(self, run_check, response):
        result = run_check("services", response)

        assert result.state is CheckState.UNKNOWN

    def test_typo_in_include_is_unknown(self, run_check):
        result = run_check("services", api.services(api.service("unbound", False)), "-i", "unbuond")

        assert result.state is CheckState.UNKNOWN
        assert "No services found (1 excluded)" in result.message


class TestIPsec:
    """IPsec tunnel check."""

    def test_connected(self, run_check):
        result = run_check("ipsec", api.ipsec(api.tunnel("site-a")))

        assert result.state is CheckState.OK
        assert "IPsec tunnels connected: site-a" in result.message
        assert "tunnels_connected=1" in result.perfdata

    def test_disconnected_is_warning(self, run_check):
        result = run_check(
            "ipsec",
            api.ipsec(api.tunnel("site-a"), api.tunnel("site-b", connected=False)),
        )

        assert result.state is CheckState.WARNING
        assert "IPsec tunnels not connected: site-b" in result.message

    def test_filtered_tunnel_is_ignored(self, run_check):
        result = run_check(
            "ipsec",
            api.ipsec(api.tunnel("site-a"), api.tunnel("site-b", connected=False)),
            "-f",
            "site-b",
        )

        assert result.state is CheckState.OK
        assert "site-b" not in result.message

    def test_no_tunnels_is_unknown(self, run_check):
        """The list is also empty if the IPsec service is not running."""
        result = run_check("ipsec", api.ipsec())

        assert result.state is CheckState.UNKNOWN
        assert "No IPsec tunnels found" in result.message

    def test_tunnels_without_description(self, run_check):
        result = run_check(
            "ipsec",
            api.ipsec(api.tunnel(None, False, name="con1"), api.tunnel(None, False, name="con2")),
        )

        assert result.state is CheckState.WARNING
        assert "IPsec tunnels not connected: con1, con2" in result.message

    def test_missing_phase_2_is_warning(self, run_check):
        result = run_check("ipsec", api.ipsec(api.tunnel("site-a", phase2=False)))

        assert result.state is CheckState.WARNING
        assert "site-a is connected, but has no phase 2" in result.output


class TestWireGuard:
    """WireGuard peer check."""

    def test_online(self, run_check):
        result = run_check("wireguard", api.wireguard(api.peer("peer-a")))

        assert result.state is CheckState.OK
        assert "1/1 WireGuard peers are online" in result.message
        assert "peers_online=1" in result.perfdata
        assert "peers_offline=0" in result.perfdata

    def test_offline_is_critical(self, run_check):
        result = run_check(
            "wireguard",
            api.wireguard(api.peer("peer-a"), api.peer("peer-b", age=None)),
        )

        assert result.state is CheckState.CRITICAL
        assert "1/2 WireGuard peers are offline" in result.message

    def test_lost_peer_is_critical(self, run_check):
        result = run_check("wireguard", api.wireguard(api.peer("peer-a", age=812)))

        assert result.state is CheckState.CRITICAL
        assert "last handshake 812s ago" in result.output

    def test_peer_which_never_connected(self, run_check):
        peer = {**api.peer("peer-a", age=None), "endpoint": "(none)"}

        assert (
            "peer-a is offline (no handshake yet)"
            in run_check("wireguard", api.wireguard(peer)).output
        )

    def test_handshake_age_is_configurable(self, run_check):
        """Idle peers without keepalive have no recent handshake."""
        result = run_check(
            "wireguard", api.wireguard(api.peer("peer-a", age=812)), "-w", "3600", "-c", "7200"
        )

        assert result.state is CheckState.OK

    def test_interfaces_are_not_treated_as_peers(self, run_check):
        result = run_check(
            "wireguard",
            api.wireguard(
                api.peer("peer-a"),
                api.peer("wg0", age=None, wg_type="interface"),
            ),
        )

        assert result.state is CheckState.OK
        assert "1/1 WireGuard peers are online" in result.message

    def test_no_peers_is_unknown(self, run_check):
        """An empty peer list means the API told us nothing, not that all is well."""
        result = run_check("wireguard", api.wireguard())

        assert result.state is CheckState.UNKNOWN
        assert "No WireGuard peers found" in result.message

    def test_filtered_peer_is_ignored(self, run_check):
        result = run_check(
            "wireguard",
            api.wireguard(api.peer("peer-a"), api.peer("peer-b", age=None)),
            "-f",
            "peer-b",
        )

        assert result.state is CheckState.OK


class TestUpdates:
    """Firmware update check."""

    def test_up_to_date(self, run_check):
        """The second response is only used after a refresh."""
        result = run_check("updates", [api.firmware(), api.firmware(status="update", upgrade=1)])

        assert result.state is CheckState.OK
        assert "System up to date" in result.message
        assert "available_updates=0" in result.perfdata

    def test_available_update_is_warning(self, run_check):
        result = run_check("updates", api.firmware(status="update", upgrade=3))

        assert result.state is CheckState.WARNING
        assert "upgrade_packages=3" in result.perfdata
        assert "available_updates=3" in result.perfdata

    def test_new_release_is_counted(self, run_check):
        result = run_check("updates", api.firmware(status="upgrade", sets=2))

        assert result.state is CheckState.WARNING
        assert "available_updates=2" in result.perfdata

    def test_update_requiring_reboot_is_critical(self, run_check):
        result = run_check("updates", api.firmware(status="upgrade", status_reboot="1"))

        assert result.state is CheckState.CRITICAL

    @pytest.mark.parametrize(
        "stored",
        [
            pytest.param({"status": "none", "status_msg": "check first"}, id="never-checked"),
            pytest.param(api.firmware(age_days=3), id="old"),
            pytest.param(api.firmware(status="error"), id="failed"),
            pytest.param({**api.firmware(), "last_check": "unknown"}, id="unknown-age"),
        ],
    )
    def test_missing_result_triggers_refresh(self, run_check, stored):
        result = run_check("updates", [stored, api.firmware(status="update", upgrade=1)])

        assert result.state is CheckState.WARNING

    @pytest.mark.parametrize(
        "response",
        [
            pytest.param(
                api.firmware(status="error", status_msg="The repository has been revoked."),
                id="with-packages",
            ),
            pytest.param(
                {"status": "error", "status_msg": "The repository has been revoked."},
                id="without-packages",
            ),
        ],
    )
    def test_failed_update_check_is_unknown(self, run_check, response):
        result = run_check("updates", response)

        assert result.state is CheckState.UNKNOWN
        assert "The repository has been revoked." in result.message

    def test_incomplete_response_is_unknown(self, run_check):
        result = run_check("updates", {"status": "ok"})

        assert result.state is CheckState.UNKNOWN
