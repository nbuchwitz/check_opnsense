"""Tests for the resource based check modes (cpu, load, memory, swap, disk)."""

import api_responses as api
import pytest

from check_opnsense import CheckState
from conftest import BASE_ARGS

# Payloads which the API may realistically return but which no check can work with.
UNUSABLE_PAYLOADS = [
    pytest.param({}, id="empty"),
    pytest.param({"headers": []}, id="no-headers"),
    pytest.param({"headers": ["truncated line"] * 5}, id="unparsable-headers"),
]


class TestCPU:
    """CPU usage check."""

    def test_ok(self, run_check):
        result = run_check("cpu", api.activity(idle=98.1))

        assert result.state is CheckState.OK
        assert "CPU usage is 1.9%" in result.message
        assert "cpu_usage=1.9%;80.0;90.0;0;100" in result.perfdata

    def test_warning(self, run_check):
        result = run_check("cpu", api.activity(idle=15.0), "-w", "80", "-c", "90")

        assert result.state is CheckState.WARNING

    def test_critical(self, run_check):
        result = run_check("cpu", api.activity(idle=5.0), "-w", "80", "-c", "90")

        assert result.state is CheckState.CRITICAL

    def test_value_at_threshold_alerts(self, run_check):
        """A value exactly on the threshold counts as reaching it."""
        result = run_check("cpu", api.activity(idle=10.0), "-w", "80", "-c", "90")

        assert result.state is CheckState.CRITICAL

    def test_zero_threshold_is_respected(self, run_check):
        """A threshold of 0 is a deliberate setting, not a missing one."""
        result = run_check("cpu", api.activity(idle=99.6), "-w", "0", "-c", "100")

        assert result.state is CheckState.WARNING

    @pytest.mark.parametrize("payload", UNUSABLE_PAYLOADS)
    def test_unusable_data_is_unknown(self, run_check, payload):
        result = run_check("cpu", payload)

        assert result.state is CheckState.UNKNOWN
        assert "No CPU usage data received" in result.message


class TestLoad:
    """Load average check."""

    def test_ok(self, run_check):
        result = run_check("load", api.activity(load1=0.88, load5=0.72, load15=0.61))

        assert result.state is CheckState.OK
        assert "load1=0.88;3.0;4.0;0" in result.perfdata

    def test_critical(self, run_check):
        result = run_check("load", api.activity(load1=5.0), "-w", "3", "-c", "4")

        assert result.state is CheckState.CRITICAL

    def test_warning(self, run_check):
        result = run_check("load", api.activity(load1=3.5), "-w", "3", "-c", "4")

        assert result.state is CheckState.WARNING

    @pytest.mark.parametrize("payload", UNUSABLE_PAYLOADS)
    def test_unusable_data_is_unknown(self, run_check, payload):
        """A check that cannot read its data must never report OK."""
        result = run_check("load", payload)

        assert result.state is CheckState.UNKNOWN
        assert "No load data received" in result.message


class TestMemory:
    """Memory usage check."""

    def test_ok(self, run_check):
        result = run_check("memory", api.system_resources(total=8192, used=2048))

        assert result.state is CheckState.OK
        assert "Memory usage is 25.0%" in result.message

    def test_arc_is_not_counted_as_used(self, run_check):
        result = run_check("memory", api.system_resources(total=8192, used=4096, arc=2048))

        assert result.state is CheckState.OK
        assert "Memory usage is 25.0%" in result.message
        assert "arc_size=2048MB" in result.perfdata

    def test_critical(self, run_check):
        result = run_check("memory", api.system_resources(total=8192, used=7800))

        assert result.state is CheckState.CRITICAL

    @pytest.mark.parametrize(
        "payload",
        [
            pytest.param({}, id="empty"),
            pytest.param({"memory": {}}, id="no-values"),
            pytest.param({"memory": {"total_frmt": "0", "used_frmt": "0"}}, id="zero-total"),
        ],
    )
    def test_unusable_data_is_unknown(self, run_check, payload):
        result = run_check("memory", payload)

        assert result.state is CheckState.UNKNOWN
        assert "No memory data received" in result.message


class TestSwap:
    """Swap usage check."""

    def test_ok(self, run_check):
        result = run_check("swap", api.system_swap(api.swap_device(total=8192, used=82)))

        assert result.state is CheckState.OK
        assert "Total swap usage is 1.0%" in result.message

    def test_critical(self, run_check):
        result = run_check("swap", api.system_swap(api.swap_device(total=100, used=95)))

        assert result.state is CheckState.CRITICAL

    def test_usage_is_summed_over_all_devices(self, run_check):
        result = run_check(
            "swap",
            api.system_swap(
                api.swap_device(device="/dev/md0", total=100, used=100),
                api.swap_device(device="/dev/gpt/swapfs", total=100, used=0),
            ),
        )

        assert result.state is CheckState.OK
        assert "Total swap usage is 50.0%" in result.message

    def test_no_swap_is_unknown(self, run_check):
        result = run_check("swap", api.system_swap())

        assert result.state is CheckState.UNKNOWN
        assert "No swap found" in result.message

    @pytest.mark.parametrize(
        "payload",
        [
            pytest.param({}, id="empty"),
            pytest.param({"swap": [{"device": "/dev/md0"}]}, id="missing-values"),
            pytest.param(
                {"swap": [{"device": "/dev/md0", "total": "0", "used": "0"}]}, id="zero-total"
            ),
        ],
    )
    def test_unusable_data_is_unknown(self, run_check, payload):
        result = run_check("swap", payload)

        assert result.state is CheckState.UNKNOWN


class TestDisk:
    """Disk usage check."""

    def test_ok(self, run_check):
        result = run_check("disk", api.system_disk(api.disk_device("/", used_pct=2)))

        assert result.state is CheckState.OK
        assert "Disk space is ok" in result.message
        assert "/=2%;80.0;90.0;0;100" in result.perfdata

    def test_warning(self, run_check):
        result = run_check("disk", api.system_disk(api.disk_device("/", used_pct=85)))

        assert result.state is CheckState.WARNING
        assert "Disk space is low on 1 disk(s)" in result.message

    def test_critical(self, run_check):
        result = run_check("disk", api.system_disk(api.disk_device("/", used_pct=95)))

        assert result.state is CheckState.CRITICAL

    def test_critical_disk_is_reported_regardless_of_device_order(self, run_check):
        """A healthy device listed last must not mask a full one listed first."""
        result = run_check(
            "disk",
            api.system_disk(
                api.disk_device("/", used_pct=95),
                api.disk_device("/var", used_pct=1),
            ),
        )

        assert result.state is CheckState.CRITICAL
        assert "critically low on 1 disk(s)" in result.message

    def test_no_devices_is_unknown(self, run_check):
        """An empty device list means the API told us nothing, not that all is well."""
        result = run_check("disk", api.system_disk())

        assert result.state is CheckState.UNKNOWN
        assert "No disks found" in result.message

    def test_all_devices_filtered_is_unknown(self, run_check):
        result = run_check("disk", api.system_disk(api.disk_device("/", used_pct=95)), "-f", "/")

        assert result.state is CheckState.UNKNOWN
        assert "No disks found" in result.message


class TestActivityParsing:
    """The top(1) style output is found by label, not by position."""

    def test_extra_header_line_does_not_shift_cpu(self, run_check):
        payload = api.activity(idle=98.1)
        payload["headers"].insert(0, "an extra line the API decided to add")

        result = run_check("cpu", payload)

        assert result.state is CheckState.OK
        assert "CPU usage is 1.9%" in result.message

    def test_extra_header_line_does_not_shift_load(self, run_check):
        payload = api.activity(load1=0.88, load5=0.72, load15=0.61)
        payload["headers"].insert(0, "an extra line the API decided to add")

        result = run_check("load", payload)

        assert result.state is CheckState.OK
        assert "load1=0.88" in result.perfdata


class TestCertificate:
    """Certificate expiry check."""

    @pytest.mark.parametrize(
        ("days", "state"),
        [
            (90, CheckState.OK),
            (30, CheckState.WARNING),
            (7, CheckState.CRITICAL),
            (-3, CheckState.CRITICAL),
        ],
    )
    def test_days_left(self, run_check, days, state):
        result = run_check("certificate", {"rows": [api.certificate("web gui", days)]})

        assert result.state is state
        assert f"'web gui'={days};30.0:;7.0:" in result.perfdata

    def test_unused_certificates_and_requests_are_ignored(self, run_check):
        rows = [
            api.certificate("web"),
            api.certificate("old", days=-90, in_use="0"),
            api.certificate("request", days=None),
        ]
        result = run_check("certificate", {"rows": rows})

        assert result.state is CheckState.OK
        assert "1 certificate(s) are valid" in result.message

    def test_thresholds_are_lower_limits(self, run_cli):
        result = run_cli(*BASE_ARGS, "-m", "certificate", "-w", "5")

        assert result.state is CheckState.UNKNOWN
        assert "must not be above" in result.output


class TestPfStates:
    """State table check."""

    @pytest.mark.parametrize(
        ("current", "state"),
        [("100", CheckState.OK), ("850", CheckState.WARNING), ("950", CheckState.CRITICAL)],
    )
    def test_usage(self, run_check, current, state):
        result = run_check("pf-states", {"current": current, "limit": "1000"})

        assert result.state is state
        assert f"states={current};;;0;1000" in result.perfdata

    def test_failed_response_is_unknown(self, run_check):
        assert run_check("pf-states", {"result": "failed"}).state is CheckState.UNKNOWN


class TestSystemStatus:
    """Check of the status messages of OPNsense."""

    @pytest.mark.parametrize(
        ("subsystems", "state"),
        [
            ({}, CheckState.OK),
            ({"override": "NOTICE"}, CheckState.OK),
            ({"override": "NOTICE", "diskspace": "WARNING"}, CheckState.WARNING),
            ({"crashreporter": "ERROR", "diskspace": "WARNING"}, CheckState.CRITICAL),
        ],
    )
    def test_status(self, run_check, subsystems, state):
        result = run_check("system-status", api.system_status(**subsystems))

        assert result.state is state
        for name in subsystems:
            assert f"Message of {name}" in result.output

    def test_filtered_message_is_ignored(self, run_check):
        result = run_check("system-status", api.system_status(firewall="ERROR"), "-f", "firewall")

        assert result.state is CheckState.OK

    def test_status_without_details_is_unknown(self, run_check):
        response = {"metadata": {"system": {"status": "ERROR"}}, "subsystems": []}

        assert run_check("system-status", response).state is CheckState.UNKNOWN

    def test_unusable_data_is_unknown(self, run_check):
        assert run_check("system-status", {}).state is CheckState.UNKNOWN


class TestTemperature:
    """Temperature check."""

    def test_highest_value_is_shown(self, run_check):
        sensors = [
            {"device": "dev.cpu.0.temperature", "temperature": "45.0"},
            {"device": "dev.cpu.1.temperature", "temperature": "85.5"},
        ]
        result = run_check("temperature", [sensors])

        assert result.state is CheckState.WARNING
        assert "Highest temperature is 85.5 °C" in result.message
        assert "dev.cpu.0.temperature=45.0;80.0;90.0" in result.perfdata

    @pytest.mark.parametrize(
        "reading", [{"temperature": value} for value in ("NaN", "inf", "", None)] + [{}]
    )
    def test_invalid_reading_is_unknown(self, run_check, reading):
        sensors = [{"device": "dev.cpu.0.temperature", **reading}]

        assert run_check("temperature", [sensors]).state is CheckState.UNKNOWN

        sensors.append({"device": "dev.cpu.1.temperature", "temperature": "95.0"})
        result = run_check("temperature", [sensors])
        assert result.state is CheckState.CRITICAL
        assert "Highest temperature is 95.0 °C" in result.message
        assert "[UNKNOWN] dev.cpu.0.temperature has no valid reading" in result.output

    def test_no_sensors_is_unknown(self, run_check):
        assert run_check("temperature", [[]]).state is CheckState.UNKNOWN


class TestUptime:
    """Uptime check."""

    @pytest.mark.parametrize(
        ("uptime", "seconds"),
        [("12 days, 03:04:05", 1047845), ("00:05:10", 310), ("1 day, 23:59:59", 172799)],
    )
    def test_uptime_is_parsed(self, run_check, uptime, seconds):
        result = run_check("uptime", {"uptime": uptime})

        assert result.state is CheckState.OK
        assert f"uptime={seconds}s;;;0" in result.perfdata

    @pytest.mark.parametrize(
        "uptime", ["N/A", "", "12 days", "05:10", "24:00:00", "00:60:00", "00:00:60"]
    )
    def test_invalid_uptime_is_unknown(self, run_check, uptime):
        assert run_check("uptime", {"uptime": uptime}).state is CheckState.UNKNOWN

    def test_recent_reboot(self, run_check):
        result = run_check("uptime", {"uptime": "00:05:10"}, "-w", "600")

        assert result.state is CheckState.WARNING
