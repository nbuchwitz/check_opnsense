#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# ------------------------------------------------------------------------------
# check_opnsense.py - A check plugin for monitoring OPNsense firewalls.
# Copyright (C) 2018 - 2026  Nicolai Buchwitz <nb@tipi-net.de>
#
# Version: 0.6.0
#
# ------------------------------------------------------------------------------
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA  02111-1307, USA.
# ------------------------------------------------------------------------------

"""OPNsense monitoring check command for various monitoring systems like Icinga and others."""

import argparse
import os
import re
import sys
from enum import Enum
from typing import Dict, List, NoReturn, Optional, Sequence, Tuple, Type, Union

try:
    import requests
    import urllib3
    from urllib3.exceptions import InsecureRequestWarning

except ImportError as e:
    print(f"[UNKNOWN] Missing python module: {e}")
    sys.exit(3)

VERSION = "0.6.0"

# Default timeout for API requests in seconds
CHECK_API_TIMEOUT = 30

# Errors raised when an API response does not have the expected shape or content
DATA_ERRORS = (KeyError, IndexError, TypeError, ValueError, ZeroDivisionError)

# Available check modes, filled in by CheckOPNsense.__init_subclass__
CHECKS: Dict[str, Type["CheckOPNsense"]] = {}


class CheckState(Enum):
    """Check return values."""

    OK = 0
    WARNING = 1
    CRITICAL = 2
    UNKNOWN = 3

    @property
    def severity(self) -> int:
        """Rank of the state. UNKNOWN does not hide a problem."""
        return ("OK", "UNKNOWN", "WARNING", "CRITICAL").index(self.name)


class RequestError(Exception):
    """The API could not be read."""


def exit_with_state(state: CheckState, message: str, perfdata: Sequence[str] = ()) -> NoReturn:
    """Print a check result and exit with the matching return code."""
    summary, *details = message.rstrip().split("\n")
    if perfdata:
        summary += f" | {' '.join(perfdata)}"

    print("\n".join([f"[{state.name}] {summary}", *details]))
    sys.exit(state.value)


class CheckArgumentParser(argparse.ArgumentParser):
    """Argument parser which reports usage errors as a check result."""

    def error(self, message: str) -> NoReturn:
        """Exit with UNKNOWN, since a usage error says nothing about the firewall."""
        self.print_usage(sys.stderr)
        exit_with_state(CheckState.UNKNOWN, f"Invalid command line: {message}")


class CheckOPNsense:
    """Base class for a check mode.

    A subclass declares which endpoint it needs and implements run() to turn
    the response into a result. Fetching, filtering, thresholds, error
    handling and output are provided here, and defining the subclass is
    enough to register the mode with --mode.
    """

    API_URL = "https://{host}:{port}/api/{uri}"

    #: Name of the mode as given to --mode
    name = ""
    #: API endpoint the check reads its data from
    endpoint = ""
    #: HTTP method used to read the endpoint
    method = "get"
    #: Warning and critical threshold to use when none are given on the command line
    defaults: Optional[Tuple[float, float]] = None
    #: What the check looks at. Finding none is UNKNOWN.
    items = ""
    #: Reported when the response cannot be read
    data_error = "Unexpected data received from OPNsense API"

    def __init_subclass__(cls, **kwargs: object) -> None:
        """Register a check mode under its name."""
        super().__init_subclass__(**kwargs)

        if cls.name:
            CHECKS[cls.name] = cls

    def __init__(self, options: argparse.Namespace) -> None:
        self.options = options
        self.perfdata = []
        self.check_result = CheckState.UNKNOWN
        self.check_message = ""
        self.check_details = []
        self.filtered_items = []
        self.counts = {state: 0 for state in CheckState}

    def check_output(self) -> NoReturn:
        """Print the check result and exit."""
        if self.items and not self.check_details:
            self.check_result = CheckState.UNKNOWN
            self.check_message = f"No {self.items} found"
            self.perfdata = []
            if self.filtered_items:
                self.check_message += f" ({len(self.filtered_items)} excluded)"

        if self.options.verbose and self.filtered_items:
            self.check_details.append("--- FILTERED ---")
            self.check_details += [f"[FILTER] {item} is excluded" for item in self.filtered_items]

        message = "\n".join([self.check_message, *self.check_details])
        exit_with_state(self.check_result, message, self.perfdata)

    def get_url(self, command: str) -> str:
        """Get API url for specific command."""
        host = self.options.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"

        return self.API_URL.format(host=host, port=self.options.port, uri=command)

    def fetch(self, uri: str, method: str = "get") -> Union[Dict, List]:
        """Fetch the json data of an API endpoint."""
        return self.request(self.get_url(uri), method)

    def request(self, url: str, method: str = "get") -> Union[Dict, List]:
        """Execute request against OPNsense API and return json data."""
        try:
            response = requests.request(
                method,
                url,
                auth=(self.options.api_key, self.options.api_secret),
                verify=not self.options.api_insecure,
                timeout=self.options.timeout,
                # The answer of any other host would be trusted
                allow_redirects=False,
            )
        except requests.exceptions.RequestException as e:
            raise RequestError(f"Could not connect to OPNsense: {self.connection_error(e)}") from e

        if response.is_redirect:
            raise RequestError("API request was redirected. Please check --hostname and --port")

        if response.ok:
            try:
                return response.json()
            except ValueError as e:
                raise RequestError(
                    "Could not fetch data from API: response is not valid JSON"
                ) from e

        if response.status_code == 401:
            raise RequestError("Could not fetch data from API: invalid API key or secret")
        if response.status_code == 403:
            raise RequestError(
                "Could not fetch data from API: Access denied. "
                "Please check if API user has sufficient permissions."
            )
        raise RequestError(
            f"Could not fetch data from API: HTTP error code was {response.status_code}"
        )

    @staticmethod
    def connection_error(error: requests.exceptions.RequestException) -> str:
        """Get a readable reason for a failed connection."""
        # Often only the text contains the reason
        text = str(error)
        if isinstance(error, requests.exceptions.Timeout):
            return "Connection timeout"
        if isinstance(error, requests.exceptions.ProxyError):
            return "Proxy connection failed"
        if isinstance(error, requests.exceptions.SSLError):
            details = re.search(r"certificate verify failed: (.+?)\.? \(_ssl", text)
            reason = f" ({details.group(1)})" if details else ""
            return f"Certificate validation failed{reason}"
        if re.search("resolve|resolution|name or service not known|gaierror", text, re.IGNORECASE):
            return "Failed to resolve hostname"
        if "refused" in text:
            return "Connection refused"
        if isinstance(error, requests.exceptions.ConnectionError):
            return "Connection failed"

        return text

    @property
    def num_items(self) -> int:
        """Number of items recorded so far."""
        return sum(self.counts.values())

    def add(self, state: CheckState, detail: str) -> None:
        """Record the state of a single item and raise the overall result to match."""
        self.counts[state] += 1
        self.check_details.append(f"[{state.name}] {detail}")

        self.raise_result(state)

    def raise_result(self, state: CheckState) -> None:
        """Set the overall result, unless it already is a more severe one."""
        self.check_result = max(self.check_result, state, key=lambda state: state.severity)

    def excluded(self, names: Sequence[str]) -> bool:
        """Tell whether any of an item's names excludes it from the check."""
        if any(name in self.options.filter for name in names):
            return True

        if self.options.filter_regex and any(
            self.options.filter_regex.search(name) for name in names
        ):
            return True

        # An include list turns the check into an allow list
        return bool(self.options.include) and not any(
            name in self.options.include for name in names
        )

    def filtered(self, *names: Optional[str]) -> bool:
        """Tell whether an item is excluded from the check, remembering it if it is.

        All names are matched, the first one is shown to the user.
        """
        known_names = [name for name in names if name]
        if not self.excluded(known_names):
            return False

        self.filtered_items.append(known_names[0] if known_names else "unnamed item")
        return True

    def thresholds(self) -> Tuple[float, float]:
        """Get the configured thresholds, falling back to the check specific defaults."""
        warning, critical = self.defaults
        configured_warning = self.options.threshold_warning
        configured_critical = self.options.threshold_critical

        return (
            warning if configured_warning is None else configured_warning,
            critical if configured_critical is None else configured_critical,
        )

    @staticmethod
    def evaluate(value: float, warning: float, critical: float) -> CheckState:
        """Map a measured value to a check state."""
        if value >= critical:
            return CheckState.CRITICAL
        if value >= warning:
            return CheckState.WARNING

        return CheckState.OK

    @staticmethod
    def activity_header(data: Dict, marker: str) -> str:
        """Get the top(1) style header line containing a marker."""
        return next((line for line in data["headers"] if marker in line), "")

    def run(self, data: Dict) -> None:
        """Turn the API response into a check result."""
        raise NotImplementedError

    def check(self) -> None:
        """Execute the real check command."""
        self.check_result = CheckState.OK

        try:
            self.run(self.fetch(self.endpoint, self.method))
        except RequestError as e:
            exit_with_state(CheckState.UNKNOWN, str(e))
        except DATA_ERRORS as e:
            exit_with_state(CheckState.UNKNOWN, f"{self.data_error} ({e})")

        self.check_output()


class UpdatesCheck(CheckOPNsense):
    """Check opnsense for system updates."""

    name = "updates"
    endpoint = "core/firmware/status"

    def run(self, data: Dict) -> None:
        """Evaluate the firmware status response."""
        if data["status"] in ("none", "error"):
            # no update information available -> trigger check
            data = self.fetch(self.endpoint, method="post")

        has_update = data["status"] in ("update", "upgrade")
        needs_reboot = data.get("status_reboot", 0) == "1"

        if has_update:
            self.check_result = CheckState.WARNING
            self.check_message = data["status_msg"]

            if needs_reboot:
                self.check_result = CheckState.CRITICAL
        else:
            self.check_message = "System up to date"

        # Performance data
        upgrade_packages = len(data["upgrade_packages"])
        reinstall_packages = len(data["reinstall_packages"])
        remove_packages = len(data["remove_packages"])
        available_updates = upgrade_packages + reinstall_packages + remove_packages
        self.perfdata.append(f"upgrade_packages={upgrade_packages}")
        self.perfdata.append(f"reinstall_packages={reinstall_packages}")
        self.perfdata.append(f"remove_packages={remove_packages}")
        self.perfdata.append(f"available_updates={available_updates}")


class IPsecCheck(CheckOPNsense):
    """Check IPsec tunnel status."""

    name = "ipsec"
    endpoint = "ipsec/sessions/search_phase1"

    def run(self, data: Dict) -> None:
        """Evaluate the IPsec session response."""
        data = self.fetch("ipsec/sessions/search_phase1")
        tunnels_connected = []
        tunnels_disconnected = []

        for row in data["rows"]:
            desc = row["phase1desc"]
            if self.filtered(desc):
                continue

            if row["connected"]:
                tunnels_connected.append(desc)
            else:
                tunnels_disconnected.append(desc)

        if tunnels_disconnected:
            self.check_result = CheckState.WARNING
            self.check_message = "IPsec tunnels not connected: " + ", ".join(tunnels_disconnected)
        elif tunnels_connected:
            self.check_message = "IPsec tunnels connected: " + ", ".join(tunnels_connected)
        else:
            self.check_message = "No IPsec tunnels configured"

        self.perfdata.append(f"tunnels_connected={len(tunnels_connected)}")
        self.perfdata.append(f"tunnels_disconnected={len(tunnels_disconnected)}")


class InterfacesCheck(CheckOPNsense):
    """Check physical interface status."""

    name = "interfaces"
    endpoint = "interfaces/overview/interfaces_info"
    items = "interfaces"

    def run(self, data: Dict) -> None:
        """Evaluate the interface response."""
        for row in data["rows"]:
            device = row.get("device", None)
            if self.filtered(device):
                continue

            if not row.get("enabled", False):
                continue

            if row.get("status", "Down") == "up":
                self.add(CheckState.OK, f"interface {device} is up")
            else:
                self.add(CheckState.CRITICAL, f"interface {device} is down")

        interfaces_up = self.counts[CheckState.OK]
        interfaces_down = self.counts[CheckState.CRITICAL]

        if interfaces_down:
            self.check_message = f"{interfaces_down} interface(s) are down"
        else:
            self.check_message = f"{interfaces_up} interface(s) are up"

        self.perfdata.append(f"interfaces_up={interfaces_up}")
        self.perfdata.append(f"interfaces_down={interfaces_down}")


class ServicesCheck(CheckOPNsense):
    """Check all configured services status via core/service/search."""

    name = "services"
    endpoint = "core/service/search"
    method = "post"
    data_error = "Could not retrieve services list from API."

    def run(self, data: Dict) -> None:
        """Evaluate the service response."""
        running_services = []
        stopped_services = []

        for row in data["rows"]:
            service_id = str(row.get("id", ""))
            name = str(row.get("name", ""))
            desc = str(row.get("description", name))
            is_running = row.get("running", 0) == 1

            if self.filtered(f"{desc} ({service_id})", service_id, name):
                continue

            if is_running:
                running_services.append(f"{desc} ({service_id})")
            else:
                stopped_services.append(f"{desc} ({service_id})")

        # Performance Data
        self.perfdata.append(f"services_running={len(running_services)}")
        self.perfdata.append(f"services_stopped={len(stopped_services)}")

        if stopped_services:
            self.check_result = CheckState.CRITICAL
            self.check_message = (
                f"{len(stopped_services)} service(s) stopped: {', '.join(stopped_services)}"
            )
        elif running_services:
            self.check_result = CheckState.OK
            self.check_message = f"All {len(running_services)} configured service(s) are running."
        else:
            self.check_result = CheckState.OK
            self.check_message = "No active services found."

        if self.options.verbose < 1:
            return

        if running_services:
            self.check_message += "\n\n--- RUNNING SERVICES ---\n"
            for service in running_services:
                self.check_message += f"[RUNNING] {service}\n"


class WireGuardCheck(CheckOPNsense):
    """Check WireGuard tunnel status."""

    name = "wireguard"
    endpoint = "wireguard/service/show"
    items = "WireGuard peers"

    def run(self, data: Dict) -> None:
        """Evaluate the WireGuard response."""
        for wgs in data["rows"]:
            if wgs.get("type", "peer") != "peer":
                continue

            name = wgs.get("name", "unknown")
            if self.filtered(name):
                continue

            endpoint = wgs.get("endpoint", "unknown")
            if wgs.get("peer-status", "offline") == "online":
                self.add(CheckState.OK, f"Peer {name} is online ({endpoint})")
            else:
                self.add(CheckState.CRITICAL, f"Peer {name} is offline ({endpoint})")

        online = self.counts[CheckState.OK]
        offline = self.counts[CheckState.CRITICAL]

        if offline:
            self.check_message = f"{offline}/{self.num_items} WireGuard peers are offline"
        else:
            self.check_message = f"{online}/{self.num_items} WireGuard peers are online"

        self.perfdata.append(f"peers_online={online}")
        self.perfdata.append(f"peers_offline={offline}")


class DiskCheck(CheckOPNsense):
    """Check available disk space."""

    name = "disk"
    endpoint = "diagnostics/system/system_disk"
    defaults = (80.0, 90.0)
    data_error = "No disk data received."
    items = "disks"

    def run(self, data: Dict) -> None:
        """Evaluate the disk usage response."""
        # Response is of this type:
        # {
        #     "devices": [
        #         {
        #             "device": "\/dev\/gpt\/rootfs",
        #             "type": "ufs",
        #             "blocks": "222G",
        #             "used": "3.9G",
        #             "available": "201G",
        #             "used_pct": 2,
        #             "mountpoint": "\/"
        #         }
        #     ]
        # }

        warn, crit = self.thresholds()

        for dev in data.get("devices", []):
            mountpoint = dev["mountpoint"]
            if self.filtered(mountpoint):
                continue

            free_space = dev["available"]
            total_space = dev["blocks"]
            used_pct = dev["used_pct"]
            available_pct = 100 - float(used_pct)

            state = self.evaluate(used_pct, warn, crit)
            qualifier = "" if state is CheckState.OK else "only "
            self.add(
                state,
                f"{mountpoint} has {qualifier}{free_space} of {total_space}"
                f" ({available_pct}%) free disk space",
            )

            # Performance data
            self.perfdata.append(f"{mountpoint}={used_pct}%;{warn};{crit};0;100")

        num_critical = self.counts[CheckState.CRITICAL]
        num_warning = self.counts[CheckState.WARNING]

        if num_critical:
            self.check_message = f"Disk space is critically low on {num_critical} disk(s)"
        elif num_warning:
            self.check_message = f"Disk space is low on {num_warning} disk(s)"
        else:
            self.check_message = "Disk space is ok"


class MemoryCheck(CheckOPNsense):
    """Check memory usage."""

    name = "memory"
    endpoint = "diagnostics/system/system_resources"
    defaults = (80.0, 90.0)
    data_error = "No memory data received."

    def run(self, data: Dict) -> None:
        """Evaluate the memory usage response."""
        warn, crit = self.thresholds()

        memory = data["memory"]
        total_mem = int(memory.get("total_frmt"))
        used_mem = int(memory.get("used_frmt"))

        # Check if the system uses ARC (ZFS Cache) and substract it from used memory
        # since it is filesystem cache that can be cleared by the system to regain space
        arc_mem = int(memory.get("arc_frmt") or 0)
        used_mem = used_mem - arc_mem

        used_pct = round(float(used_mem / total_mem * 100), 1)

        self.perfdata.append(f"memory={used_pct}%;{warn};{crit};0;100;")
        if arc_mem > 0:
            self.perfdata.append(f"arc_size={arc_mem}MB;")
            self.check_details.append(f"Additional memory used for ARC: {arc_mem}MB")

        self.check_result = self.evaluate(used_pct, warn, crit)
        self.check_message = f"Memory usage is {used_pct}%"


class SwapCheck(CheckOPNsense):
    """Check swap usage."""

    name = "swap"
    endpoint = "diagnostics/system/system_swap"
    defaults = (80.0, 90.0)
    data_error = "No swap data received."
    items = "swap"

    def run(self, data: Dict) -> None:
        """Evaluate the swap usage response."""
        warn, crit = self.thresholds()

        num_devs = 0
        total_swap = 0
        total_used_swap = 0
        total_used_pct = 0

        for dev in data.get("swap", []):
            swap_device = dev.get("device")
            if self.filtered(swap_device):
                continue

            num_devs += 1
            swap = int(dev.get("total"))
            total_swap += swap

            used_swap = int(dev.get("used"))
            total_used_swap += used_swap

            used_pct = round(float(used_swap / swap * 100), 1)

            self.check_details.append(f"Swap usage on {swap_device} is {used_pct}%")
            # Performance data
            self.perfdata.append(f"{swap_device}={used_pct}%;{warn};{crit};0;100")

        if num_devs > 0:
            total_used_pct = round(float(total_used_swap / total_swap * 100), 1)

        self.check_result = self.evaluate(total_used_pct, warn, crit)
        self.check_message = f"Total swap usage is {total_used_pct}%"


class CPUCheck(CheckOPNsense):
    """Check CPU usage."""

    name = "cpu"
    endpoint = "diagnostics/activity/get_activity"
    defaults = (80.0, 90.0)
    data_error = "No CPU usage data received."

    def run(self, data: Dict) -> None:
        """Evaluate the CPU activity response."""
        warn, crit = self.thresholds()

        # "CPU:  0.0% user,  0.0% nice,  0.4% system,  0.0% interrupt, 99.6% idle"
        tokens = self.activity_header(data, "CPU:").replace(",", " ").split()
        idle_pct = float(tokens[tokens.index("idle") - 1].strip("%"))
        used_pct = round(100.0 - idle_pct, 1)

        self.perfdata.append(f"cpu_usage={used_pct}%;{warn};{crit};0;100")

        self.check_result = self.evaluate(used_pct, warn, crit)
        self.check_message = f"CPU usage is {used_pct}%"


class LoadCheck(CheckOPNsense):
    """Check load."""

    name = "load"
    endpoint = "diagnostics/activity/get_activity"
    defaults = (3.0, 4.0)
    data_error = "No load data received."

    def run(self, data: Dict) -> None:
        """Evaluate the load average response."""
        warn, crit = self.thresholds()

        # "last pid: 24927;  load averages:  2.06,  0.74,  0.29  up 0+00:00:52    08:44:18"
        marker = "load averages:"
        averages = self.activity_header(data, marker).split(marker)[1].split()
        loads = {
            "load1": float(averages[0].strip(",")),
            "load5": float(averages[1].strip(",")),
            "load15": float(averages[2].strip(",")),
        }

        for name, value in loads.items():
            self.add(self.evaluate(value, warn, crit), f"{name} is {value}")
            self.perfdata.append(f"{name}={value};{warn};{crit};0;")

        if self.counts[CheckState.CRITICAL]:
            self.check_message = "Load is critical."
        elif self.counts[CheckState.WARNING]:
            self.check_message = "Load is warning."
        else:
            self.check_message = "Load is ok."


def hostname_type(value: str) -> str:
    """Reject URLs and empty hostnames."""
    if not value.strip() or "/" in value:
        raise argparse.ArgumentTypeError("must be a hostname or IP address")

    return value.strip()


def timeout_type(value: str) -> int:
    """Accept a positive number of seconds."""
    if not value.isdecimal() or int(value) < 1:
        raise argparse.ArgumentTypeError("must be a positive number of seconds")

    return int(value)


def split_list(value: str) -> List[str]:
    """Split a comma separated option value into its entries."""
    return [item.strip() for item in value.split(",") if item.strip()]


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    p = CheckArgumentParser(description="Check command OPNsense firewall monitoring")
    p.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {VERSION}",
    )

    api_opts = p.add_argument_group("API Options")

    api_opts.add_argument(
        "-H",
        "--hostname",
        required=True,
        type=hostname_type,
        help="OPNsense hostname or ip address",
    )
    api_opts.add_argument(
        "-p",
        "--port",
        required=False,
        dest="port",
        help="OPNsense https-api port",
        default=443,
        type=int,
    )
    api_opts.add_argument(
        "--api-key",
        dest="api_key",
        default=os.environ.get("OPNSENSE_API_KEY"),
        help="API key (See OPNsense user manager), defaults to $OPNSENSE_API_KEY",
    )
    api_opts.add_argument(
        "--api-secret",
        dest="api_secret",
        default=os.environ.get("OPNSENSE_API_SECRET"),
        help="API secret (See OPNsense user manager), defaults to $OPNSENSE_API_SECRET",
    )
    api_opts.add_argument(
        "-t",
        "--timeout",
        dest="timeout",
        type=timeout_type,
        default=CHECK_API_TIMEOUT,
        help=f"API request timeout in seconds (default: {CHECK_API_TIMEOUT})",
    )
    api_opts.add_argument(
        "-k",
        "--insecure",
        dest="api_insecure",
        action="store_true",
        default=False,
        help="Don't verify HTTPS certificate",
    )

    check_opts = p.add_argument_group("Check Options")

    check_opts.add_argument(
        "-m",
        "--mode",
        choices=tuple(CHECKS),
        required=True,
        help="Mode to use.",
    )
    check_opts.add_argument(
        "-w",
        "--warning",
        dest="threshold_warning",
        type=float,
        help="Warning threshold for check value",
    )
    check_opts.add_argument(
        "-c",
        "--critical",
        dest="threshold_critical",
        type=float,
        help="Critical threshold for check value",
    )
    check_opts.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="Show additional details, e.g. the excluded items",
        required=False,
    )
    check_opts.add_argument(
        "-f",
        "--filter",
        type=str,
        default="",
        help=(
            "Comma separated list of items to exclude from the output and the exit code "
            "calculation. Example: 'Disk 1, Disk 2'."
        ),
    )
    check_opts.add_argument(
        "--filter-regex",
        dest="filter_regex",
        type=str,
        default="",
        help="Exclude every item matching this regular expression. Example: 'lo[0-9]+'.",
    )
    check_opts.add_argument(
        "-i",
        "--include",
        type=str,
        default="",
        help=(
            "Comma separated list of the only items to check. Everything else is excluded. "
            "Example: 'igb0, igb1'."
        ),
    )

    options = p.parse_args(argv)

    options.filter = split_list(options.filter)
    options.include = split_list(options.include)

    try:
        options.filter_regex = re.compile(options.filter_regex) if options.filter_regex else None
    except re.error as e:
        p.error(f"--filter-regex is not a valid regular expression: {e}")

    # Credentials may come from the environment instead, to keep them out of the process list
    for option, variable in (
        ("api_key", "OPNSENSE_API_KEY"),
        ("api_secret", "OPNSENSE_API_SECRET"),
    ):
        if not getattr(options, option):
            flag = option.replace("_", "-")
            p.error(f"--{flag} is required unless {variable} is set")

    return options


def main() -> None:
    """Run the check command."""
    try:
        options = parse_args()
        if options.api_insecure:
            urllib3.disable_warnings(category=InsecureRequestWarning)

        CHECKS[options.mode](options).check()
    except Exception as e:  # a check plugin must never exit with a traceback
        exit_with_state(CheckState.UNKNOWN, f"Unhandled error: {e}")


if __name__ == "__main__":
    main()
