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
import math
import os
import re
import ssl
import sys
import time
from datetime import datetime, timedelta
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

# Refresh the result of the update check if it is older
UPDATE_CHECK_MAX_AGE = timedelta(days=1)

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


class NoResponseError(RequestError):
    """Other requests would fail as well."""


class AccessDeniedError(RequestError):
    """The API user lacks a privilege."""


def exit_with_state(state: CheckState, message: str, perfdata: Sequence[str] = ()) -> NoReturn:
    """Print a check result and exit with the matching return code."""
    # "|" starts the performance data
    summary, *details = message.replace("|", "/").rstrip().split("\n")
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
    #: Privilege the API user needs, as named in the user manager
    privilege = ""
    #: HTTP method used to read the endpoint
    method = "get"
    #: Default warning and critical threshold. Without it the mode rejects -w and -c.
    defaults: Optional[Tuple[Optional[float], Optional[float]]] = None
    #: Alert on low instead of high values
    lower = False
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

        # Names may contain line breaks
        lines = [" ".join(line.split()) for line in (self.check_message, *self.check_details)]
        exit_with_state(self.check_result, "\n".join(lines), self.perfdata)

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
                verify=self.options.api_ca_file or not self.options.api_insecure,
                timeout=self.options.timeout,
                # The answer of any other host would be trusted
                allow_redirects=False,
            )
        except requests.exceptions.RequestException as e:
            raise NoResponseError(
                f"Could not connect to OPNsense: {self.connection_error(e)}"
            ) from e

        if response.is_redirect:
            raise NoResponseError("API request was redirected. Please check --hostname and --port")

        if response.ok:
            try:
                return response.json()
            except ValueError as e:
                raise RequestError(
                    "Could not fetch data from API: response is not valid JSON"
                ) from e

        if response.status_code == 401:
            raise NoResponseError("Could not fetch data from API: invalid API key or secret")
        if response.status_code == 403:
            raise AccessDeniedError(
                "Could not fetch data from API: Access denied. "
                f"The API user needs the privilege '{self.privilege}'"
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

    @classmethod
    def thresholds(cls, options: argparse.Namespace) -> Tuple[Optional[float], Optional[float]]:
        """Get the configured thresholds, falling back to the check specific defaults."""
        warning, critical = cls.defaults or (None, None)
        if options.threshold_warning is not None:
            warning = options.threshold_warning
        if options.threshold_critical is not None:
            critical = options.threshold_critical

        return warning, critical

    def evaluate(self, value: float) -> CheckState:
        """Compare a measured value with the thresholds."""
        if not math.isfinite(value):
            raise ValueError(f"invalid value {value}")

        warning, critical = self.thresholds(self.options)
        for limit, state in ((critical, CheckState.CRITICAL), (warning, CheckState.WARNING)):
            if limit is not None and (value <= limit if self.lower else value >= limit):
                return state

        return CheckState.OK

    def add_perfdata(
        self,
        label: str,
        value: float,
        unit: str = "",
        thresholds: bool = False,
        minimum: Optional[float] = None,
        maximum: Optional[float] = None,
    ) -> None:
        """Add a value to the performance data."""
        limits = self.thresholds(self.options) if thresholds else (None, None)
        suffix = ":" if self.lower else ""
        fields = [
            f"{value}{unit}",
            *("" if limit is None else f"{limit}{suffix}" for limit in limits),
            *("" if limit is None else str(limit) for limit in (minimum, maximum)),
        ]

        label = re.sub(r"[=|\s]+", lambda match: " " if match[0].isspace() else "_", label)
        if " " in label or "'" in label:
            label = "'" + label.replace("'", "''") + "'"
        self.perfdata.append(f"{label}={';'.join(fields).rstrip(';')}")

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
    privilege = "System: Firmware"

    def run(self, data: Dict) -> None:
        """Evaluate the firmware status response."""
        if self.needs_refresh(data):
            # Contacts the mirror
            data = self.fetch(self.endpoint, method="post")

        # The status is also "none" if OPNsense never looked for updates
        if data["status"] not in ("none", "update", "upgrade") or "upgrade_packages" not in data:
            raise RequestError(f"Could not check for updates: {data['status_msg']}")

        if data["status"] == "none":
            self.check_message = "System up to date"
        else:
            needs_reboot = data.get("status_reboot") == "1"
            self.check_result = CheckState.CRITICAL if needs_reboot else CheckState.WARNING
            self.check_message = data["status_msg"]

        for name in ("upgrade_packages", "reinstall_packages", "remove_packages"):
            self.add_perfdata(name, len(data[name]))
        # Includes new packages and downgrades, or the sets of a new release
        self.add_perfdata(
            "available_updates", len(data.get("all_packages") or data.get("all_sets") or ())
        )

    @staticmethod
    def needs_refresh(data: Dict) -> bool:
        """Tell whether the stored result of the last update check is missing, failed or old."""
        if data["status"] == "error" or "upgrade_packages" not in data:
            return True

        # "Mon Dec 28 17:53:29 CET 2026", the time zone is ignored
        try:
            _, month, day, clock, *_, year = data["last_check"].split()
            last_check = datetime.strptime(f"{year} {month} {day} {clock}", "%Y %b %d %H:%M:%S")
        except (KeyError, ValueError):
            return True

        return datetime.now() - last_check > UPDATE_CHECK_MAX_AGE


class IPsecCheck(CheckOPNsense):
    """Check IPsec tunnel status."""

    name = "ipsec"
    endpoint = "ipsec/sessions/search_phase1"
    privilege = "Status: IPsec"
    # Also empty if the IPsec service is not running
    items = "IPsec tunnels"

    def run(self, data: Dict) -> None:
        """Evaluate the IPsec session response."""
        connected = []
        problems = []

        for row in data["rows"]:
            tunnel = row.get("phase1desc") or row["name"]
            if self.filtered(tunnel, row.get("name")):
                continue

            if not row["connected"]:
                self.add(CheckState.WARNING, f"{tunnel} is not connected")
                problems.append(tunnel)
            elif row.get("install-time", "") is None:
                self.add(CheckState.WARNING, f"{tunnel} is connected, but has no phase 2")
                problems.append(tunnel)
            else:
                self.add(CheckState.OK, f"{tunnel} is connected")
                connected.append(tunnel)

        if problems:
            self.check_message = "IPsec tunnels not connected: " + ", ".join(problems)
        else:
            self.check_message = "IPsec tunnels connected: " + ", ".join(connected)

        self.add_perfdata("tunnels_connected", len(connected))
        self.add_perfdata("tunnels_disconnected", len(problems))


class InterfacesCheck(CheckOPNsense):
    """Check physical interface status."""

    name = "interfaces"
    endpoint = "interfaces/overview/interfaces_info"
    privilege = "Status: Interfaces"
    items = "interfaces"

    def run(self, data: Dict) -> None:
        """Evaluate the interface response."""
        for row in data["rows"]:
            if not row.get("enabled"):
                continue

            device, description = row["device"], row.get("description")
            if self.filtered(device, description, row.get("identifier")):
                continue

            name = f"{device} ({description})" if description else device
            # Wireless interfaces are "associated"
            if row.get("status") in ("up", "associated"):
                self.add(CheckState.OK, f"interface {name} is up")
            else:
                self.add(CheckState.CRITICAL, f"interface {name} is down")

        up = self.counts[CheckState.OK]
        down = self.counts[CheckState.CRITICAL]
        self.check_message = (
            f"{down} interface(s) are down" if down else f"{up} interface(s) are up"
        )
        self.add_perfdata("interfaces_up", up)
        self.add_perfdata("interfaces_down", down)


class ServicesCheck(CheckOPNsense):
    """Check all configured services status via core/service/search."""

    name = "services"
    endpoint = "core/service/search"
    privilege = "Status: Services"
    method = "post"
    data_error = "Could not retrieve services list from API."
    items = "services"

    def run(self, data: Dict) -> None:
        """Evaluate the service response."""
        stopped = []

        for row in data["rows"]:
            service_id, name = str(row["id"]), row.get("name")
            service = f"{row.get('description') or name} ({service_id})"
            if self.filtered(service, service_id, name):
                continue

            if row["running"]:
                self.add(CheckState.OK, f"{service} is running")
            else:
                self.add(CheckState.CRITICAL, f"{service} is stopped")
                stopped.append(service)

        running = self.counts[CheckState.OK]
        if stopped:
            self.check_message = f"{len(stopped)} service(s) stopped: {', '.join(stopped)}"
        else:
            self.check_message = f"All {running} configured service(s) are running."

        self.add_perfdata("services_running", running)
        self.add_perfdata("services_stopped", len(stopped))


class WireGuardCheck(CheckOPNsense):
    """Check WireGuard tunnel status."""

    name = "wireguard"
    endpoint = "wireguard/service/show"
    privilege = "VPN: WireGuard: Status"
    # Seconds since the last handshake, same limit as in OPNsense
    defaults = (300.0, 300.0)
    items = "WireGuard peers"

    def run(self, data: Dict) -> None:
        """Evaluate the WireGuard response."""
        for row in data["rows"]:
            if row.get("type", "peer") != "peer":
                continue

            name = row.get("name") or row.get("public-key") or "unknown"
            if self.filtered(name, row.get("public-key")):
                continue

            age = row.get("latest-handshake-age")
            if age is not None:
                state = self.evaluate(age)
                details = f"last handshake {age}s ago"
            else:
                online = row.get("peer-status") == "online"
                state = CheckState.OK if online else CheckState.CRITICAL
                details = "" if online else "no handshake yet"

            status = "online" if state is CheckState.OK else "offline"
            # "(none)" if the peer never connected
            endpoint = row.get("endpoint")
            details = ", ".join(part for part in (endpoint, details) if part and part != "(none)")
            self.add(state, f"Peer {name} is {status} ({details})")

        online = self.counts[CheckState.OK]
        offline = self.num_items - online
        count, status = (offline, "offline") if offline else (online, "online")
        self.check_message = f"{count}/{self.num_items} WireGuard peers are {status}"
        self.add_perfdata("peers_online", online)
        self.add_perfdata("peers_offline", offline)


class DiskCheck(CheckOPNsense):
    """Check available disk space."""

    name = "disk"
    endpoint = "diagnostics/system/system_disk"
    privilege = "Lobby: Dashboard"
    defaults = (80.0, 90.0)
    data_error = "No disk data received."
    items = "disks"

    def run(self, data: Dict) -> None:
        """Evaluate the disk usage response."""
        for dev in data["devices"]:
            mountpoint = dev["mountpoint"]
            if self.filtered(mountpoint):
                continue

            used_pct = dev["used_pct"]
            state = self.evaluate(used_pct)
            qualifier = "" if state is CheckState.OK else "only "
            self.add(
                state,
                f"{mountpoint} has {qualifier}{dev['available']} of {dev['blocks']}"
                f" ({100 - float(used_pct)}%) free disk space",
            )
            self.add_perfdata(mountpoint, used_pct, "%", thresholds=True, minimum=0, maximum=100)

        if self.counts[CheckState.CRITICAL]:
            count = self.counts[CheckState.CRITICAL]
            self.check_message = f"Disk space is critically low on {count} disk(s)"
        elif self.counts[CheckState.WARNING]:
            count = self.counts[CheckState.WARNING]
            self.check_message = f"Disk space is low on {count} disk(s)"
        else:
            self.check_message = "Disk space is ok"


class MemoryCheck(CheckOPNsense):
    """Check memory usage."""

    name = "memory"
    endpoint = "diagnostics/system/system_resources"
    privilege = "Lobby: Dashboard"
    defaults = (80.0, 90.0)
    data_error = "No memory data received."

    def run(self, data: Dict) -> None:
        """Evaluate the memory usage response."""
        memory = data["memory"]
        total_mem = int(memory["total_frmt"])
        # The ARC (ZFS cache) counts as used, but is reclaimable
        arc_mem = int(memory.get("arc_frmt") or 0)
        used_pct = round((int(memory["used_frmt"]) - arc_mem) / total_mem * 100, 1)

        self.check_result = self.evaluate(used_pct)
        self.check_message = f"Memory usage is {used_pct}%"
        self.add_perfdata("memory", used_pct, "%", thresholds=True, minimum=0, maximum=100)
        if arc_mem > 0:
            self.add_perfdata("arc_size", arc_mem, "MB")
            self.check_details.append(f"Additional memory used for ARC: {arc_mem}MB")


class SwapCheck(CheckOPNsense):
    """Check swap usage."""

    name = "swap"
    endpoint = "diagnostics/system/system_swap"
    privilege = "Lobby: Dashboard"
    defaults = (80.0, 90.0)
    data_error = "No swap data received."
    items = "swap"

    def run(self, data: Dict) -> None:
        """Evaluate the swap usage response."""
        total = used = 0

        for dev in data["swap"]:
            device = dev["device"]
            if self.filtered(device):
                continue

            dev_total, dev_used = int(dev["total"]), int(dev["used"])
            total += dev_total
            used += dev_used

            used_pct = round(dev_used / dev_total * 100, 1)
            self.check_details.append(f"Swap usage on {device} is {used_pct}%")
            self.add_perfdata(device, used_pct, "%", thresholds=True, minimum=0, maximum=100)

        if total:
            total_pct = round(used / total * 100, 1)
            self.check_result = self.evaluate(total_pct)
            self.check_message = f"Total swap usage is {total_pct}%"


class CPUCheck(CheckOPNsense):
    """Check CPU usage."""

    name = "cpu"
    endpoint = "diagnostics/activity/get_activity"
    privilege = "Diagnostics: System Activity"
    defaults = (80.0, 90.0)
    data_error = "No CPU usage data received."

    def run(self, data: Dict) -> None:
        """Evaluate the CPU activity response."""
        # "CPU:  0.0% user,  0.0% nice,  0.4% system,  0.0% interrupt, 99.6% idle"
        tokens = self.activity_header(data, "CPU:").replace(",", " ").split()
        idle_pct = float(tokens[tokens.index("idle") - 1].strip("%"))
        used_pct = round(100.0 - idle_pct, 1)

        self.check_result = self.evaluate(used_pct)
        self.check_message = f"CPU usage is {used_pct}%"
        self.add_perfdata("cpu_usage", used_pct, "%", thresholds=True, minimum=0, maximum=100)


class LoadCheck(CheckOPNsense):
    """Check load."""

    name = "load"
    endpoint = "diagnostics/activity/get_activity"
    privilege = "Diagnostics: System Activity"
    defaults = (3.0, 4.0)
    data_error = "No load data received."

    def run(self, data: Dict) -> None:
        """Evaluate the load average response."""
        # "last pid: 24927;  load averages:  2.06,  0.74,  0.29  up 0+00:00:52    08:44:18"
        marker = "load averages:"
        averages = self.activity_header(data, marker).split(marker)[1].split()
        for index, name in enumerate(("load1", "load5", "load15")):
            value = float(averages[index].strip(","))
            self.add(self.evaluate(value), f"{name} is {value}")
            self.add_perfdata(name, value, thresholds=True, minimum=0)

        if self.counts[CheckState.CRITICAL]:
            self.check_message = "Load is critical."
        elif self.counts[CheckState.WARNING]:
            self.check_message = "Load is warning."
        else:
            self.check_message = "Load is ok."


class GatewaysCheck(CheckOPNsense):
    """Check the gateways."""

    name = "gateways"
    endpoint = "routes/gateway/status"
    privilege = "System: Gateways"
    items = "gateways"

    STATES = {
        "none": CheckState.OK,
        "delay": CheckState.WARNING,
        "loss": CheckState.WARNING,
        "delay+loss": CheckState.WARNING,
        "down": CheckState.CRITICAL,
        "force_down": CheckState.CRITICAL,
    }

    def run(self, data: Dict) -> None:
        """Evaluate the gateway status response."""
        problems = []

        for gateway in data["items"]:
            name = gateway["name"]
            if self.filtered(name):
                continue

            state = self.STATES.get(gateway["status"], CheckState.UNKNOWN)
            details = f"{name} is {gateway['status_translated']}"
            # "12.3 ms", or "~" without monitoring
            for key, unit in (("loss", "%"), ("delay", "ms")):
                if gateway[key] != "~":
                    details += f", {key} {gateway[key]}"
                    value = float(gateway[key].split()[0])
                    self.add_perfdata(f"{name}_{key}", value, unit, minimum=0)

            self.add(state, details)
            if state is not CheckState.OK:
                problems.append(name)

        if problems:
            self.check_message = f"Gateways with problems: {', '.join(problems)}"
        else:
            self.check_message = f"{self.num_items} gateway(s) are online"


class OpenVPNCheck(CheckOPNsense):
    """Check OpenVPN servers and clients."""

    name = "openvpn"
    endpoint = "openvpn/service/search_sessions"
    privilege = "Status: OpenVPN"
    items = "OpenVPN instances"

    def run(self, data: Dict) -> None:
        """Evaluate the OpenVPN session response."""
        problems = []
        seen = set()
        sessions = 0

        for row in data["rows"]:
            # Connected clients have their own row with the ID "<instance>_<address>"
            instance = str(row["id"]).partition("_")[0]
            name = row.get("description") or instance
            is_session = bool(row.get("is_client"))
            if instance not in seen:
                seen.add(instance)
                if self.filtered(name, instance):
                    continue

                status = row.get("status") or "not running"
                if status in ("ok", "connected"):
                    self.add(CheckState.OK, f"{row['type']} {name} is up")
                else:
                    self.add(CheckState.CRITICAL, f"{row['type']} {name} is down ({status})")
                    problems.append(name)
            elif self.excluded([name, instance]):
                continue

            sessions += is_session

        if problems:
            self.check_message = f"OpenVPN instances down: {', '.join(problems)}"
        else:
            self.check_message = f"{self.num_items} OpenVPN instance(s) are up"

        self.add_perfdata("instances_up", self.counts[CheckState.OK])
        self.add_perfdata("instances_down", len(problems))
        self.add_perfdata("client_sessions", sessions)


class CarpCheck(CheckOPNsense):
    """Check the state of the CARP addresses."""

    name = "carp"
    endpoint = "diagnostics/interface/get_vip_status"
    privilege = "Interfaces: Virtual IPs: Status"
    items = "CARP addresses"

    def run(self, data: Dict) -> None:
        """Evaluate the CARP status response."""
        expected = self.options.expected_carp_state

        for vip in data["rows"]:
            name = f"{vip['subnet']} on {vip['interface']} (VHID {vip['vhid']})"
            if self.filtered(name, vip["subnet"], vip["interface"]):
                continue

            status = vip["status"]
            if status not in ("MASTER", "BACKUP"):
                self.add(CheckState.CRITICAL, f"{name} is {status}")
            elif expected and status != expected.upper():
                self.add(CheckState.WARNING, f"{name} is {status}, expected {expected.upper()}")
            else:
                self.add(CheckState.OK, f"{name} is {status}")

        problems = self.num_items - self.counts[CheckState.OK]
        if problems:
            self.check_message = f"{problems} of {self.num_items} CARP addresses have problems"
        else:
            self.check_message = f"{self.num_items} CARP address(es) are ok"

        if data["carp"]["maintenancemode"]:
            self.raise_result(CheckState.WARNING)
            self.check_message += ", maintenance mode is active"
        elif int(data["carp"]["demotion"]) > 0:
            self.raise_result(CheckState.WARNING)
            self.check_message += ", the firewall demoted itself because of a problem"


class CertificateCheck(CheckOPNsense):
    """Check when the certificates used by OPNsense expire."""

    name = "certificate"
    endpoint = "trust/cert/search"
    privilege = "System: Trust: Certificates"
    # Days left
    defaults = (30.0, 7.0)
    lower = True
    items = "certificates in use"

    def run(self, data: Dict) -> None:
        """Evaluate the certificate response."""
        now = time.time()

        for cert in data["rows"]:
            # Skip signing requests and leftovers from renewals
            if not cert["valid_to"] or cert["in_use"] != "1":
                continue

            name = cert.get("descr") or cert["commonname"]
            if self.filtered(name, cert.get("commonname")):
                continue

            days = math.floor((int(cert["valid_to"]) - now) / 86400)
            details = f"expires in {days} day(s)" if days >= 0 else "is expired"
            self.add(self.evaluate(days), f"{name} {details}")
            self.add_perfdata(name, days, thresholds=True)

        problems = self.num_items - self.counts[CheckState.OK]
        if problems:
            self.check_message = f"{problems} certificate(s) are expired or expire soon"
        else:
            self.check_message = f"{self.num_items} certificate(s) are valid"


class PfStatesCheck(CheckOPNsense):
    """Check the usage of the firewall state table."""

    name = "pf-states"
    endpoint = "diagnostics/firewall/pf_states"
    privilege = "Lobby: Dashboard"
    defaults = (80.0, 90.0)
    data_error = "No state table data received."

    def run(self, data: Dict) -> None:
        """Evaluate the state table response."""
        current, limit = int(data["current"]), int(data["limit"])
        used_pct = round(current / limit * 100, 1)

        self.check_result = self.evaluate(used_pct)
        self.check_message = f"State table usage is {used_pct}% ({current} of {limit})"
        self.add_perfdata("usage", used_pct, "%", thresholds=True, minimum=0, maximum=100)
        self.add_perfdata("states", current, minimum=0, maximum=limit)


class SystemStatusCheck(CheckOPNsense):
    """Check the problems reported by OPNsense, like crashes."""

    name = "system-status"
    endpoint = "core/system/status"
    privilege = "System: Status"

    STATES = {
        "NOTICE": CheckState.OK,
        "WARNING": CheckState.WARNING,
        "ERROR": CheckState.CRITICAL,
    }

    def run(self, data: Dict) -> None:
        """Evaluate the system status response."""
        # "subsystems" is missing if there are no messages
        overall = data["metadata"]["system"]["status"]
        for key, status in dict(data.get("subsystems") or {}).items():
            title = status.get("title") or key
            if self.filtered(title, key):
                continue

            state = self.STATES.get(status["status"], CheckState.UNKNOWN)
            self.add(state, f"{title}: {status['message']}")

        problems = self.num_items - self.counts[CheckState.OK]
        if problems:
            self.check_message = f"OPNsense reports {problems} problem(s)"
        # A number if there are no messages
        elif overall not in ("OK", 2) and not (self.check_details or self.filtered_items):
            self.check_result = CheckState.UNKNOWN
            self.check_message = f"OPNsense reports the status {overall} without details"
        else:
            self.check_message = "OPNsense reports no problems"


class TemperatureCheck(CheckOPNsense):
    """Check the temperature sensors."""

    name = "temperature"
    endpoint = "diagnostics/system/system_temperature"
    privilege = "Lobby: Dashboard"
    defaults = (80.0, 90.0)
    items = "temperature sensors"

    def run(self, data: List) -> None:
        """Evaluate the temperature response."""
        highest = None

        for sensor in data:
            name = sensor["device"]
            if self.filtered(name):
                continue

            try:
                value = float(sensor["temperature"])
                state = self.evaluate(value)
            except (KeyError, TypeError, ValueError):
                # Must not hide the other sensors
                self.add(CheckState.UNKNOWN, f"{name} has no valid reading")
                continue

            self.add(state, f"{name} is {value} °C")
            self.add_perfdata(name, value, thresholds=True)
            highest = value if highest is None else max(highest, value)

        if highest is None:
            self.check_message = "No valid temperature readings"
        else:
            self.check_message = f"Highest temperature is {highest} °C"


class UptimeCheck(CheckOPNsense):
    """Check the uptime."""

    name = "uptime"
    endpoint = "diagnostics/system/system_time"
    privilege = "Lobby: Dashboard"
    # Seconds
    defaults = (None, None)
    lower = True

    def run(self, data: Dict) -> None:
        """Evaluate the system time response."""
        # "12 days, 03:04:05" with "days" translated, or "03:04:05"
        time_format = r"(?:(\d+) [^\d,]+, )?([01]\d|2[0-3]):([0-5]\d):([0-5]\d)"
        match = re.fullmatch(time_format, data["uptime"])
        if not match:
            raise ValueError(f"invalid uptime '{data['uptime']}'")

        days, hours, minutes, seconds = (int(number or 0) for number in match.groups())
        uptime = ((days * 24 + hours) * 60 + minutes) * 60 + seconds

        self.check_result = self.evaluate(uptime)
        self.check_message = f"Uptime is {data['uptime']}"
        self.add_perfdata("uptime", uptime, "s", thresholds=True, minimum=0)


def check_setup(options: argparse.Namespace) -> NoReturn:
    """Test the connection and which modes the API user may use."""
    modes = [CHECKS[options.mode]] if options.mode else list(CHECKS.values())
    try:
        errors = {mode: probe_mode(mode, options) for mode in modes}
    except NoResponseError as e:
        print_setup_error(str(e))
        sys.exit(1)

    print_setup_step("OK", f"Connected to {options.hostname}")
    if options.api_insecure:
        print_setup_step("WARNING", "Certificate is not verified (--insecure)")
    else:
        print_setup_step("OK", "Certificate is valid")
    print_setup_step("OK", "API key is accepted")
    try:
        information = CheckOPNsense(options).fetch("diagnostics/system/system_information")
        print_setup_step("OK", information["versions"][0])
    except (RequestError, *DATA_ERRORS):
        pass  # Needs a privilege which the selected modes may not need

    # Only a selected mode has to work
    problem = "FAILED" if options.mode else "WARNING"
    print_privileges(errors, problem)
    sys.exit(1 if options.mode and any(errors.values()) else 0)


def probe_mode(mode: Type[CheckOPNsense], options: argparse.Namespace) -> Optional[RequestError]:
    """Get the error for the endpoint of a mode, if there is one."""
    try:
        mode(options).fetch(mode.endpoint, mode.method)
    except NoResponseError:
        raise
    except RequestError as e:
        return e

    return None


def print_privileges(
    errors: Dict[Type[CheckOPNsense], Optional[RequestError]], problem: str
) -> None:
    """Print the privileges with the modes which need them, and other errors of the modes."""
    privileges = {}
    for mode in errors:
        privileges.setdefault(mode.privilege, []).append(mode)

    print("\nPrivileges:")
    missing = False
    for privilege, modes in privileges.items():
        usage = f"needed for {', '.join(mode.name for mode in modes)}"
        if any(isinstance(errors[mode], AccessDeniedError) for mode in modes):
            missing = True
            print_setup_step(problem, f"{privilege} is missing", usage)
        else:
            print_setup_step("OK", privilege, usage)

    failed = {
        mode.name: error
        for mode, error in errors.items()
        if error and not isinstance(error, AccessDeniedError)
    }
    if failed:
        print("\nModes with errors:")
        for name, error in failed.items():
            print_setup_step(problem, f"{name}: {error}")

    if missing:
        print("\nTo add privileges, edit the API user in System: Access: Users")


def print_setup_step(status: str, message: str, details: str = "") -> None:
    """Print the result of a setup step, with colors if stdout is a terminal."""
    label = f"{status:<8}"
    if sys.stdout.isatty() and "NO_COLOR" not in os.environ:
        color = {"OK": 32, "WARNING": 33}.get(status, 31)
        label = f"\033[{color}m{label}\033[0m"

    print(f"{label} {message}")
    if details:
        print(f"{'':<8} {details}")


def print_setup_error(message: str) -> None:
    """Print an error with a hint."""
    hints = {
        "Failed to resolve": "Check --hostname and the DNS server",
        "Connection": "Check --hostname, --port and the firewall",
        "Certificate": "Check the CA (--ca-file) and the names in the certificate",
        "invalid API key": "Check the key and secret, and that the API user is not disabled",
    }
    hint = next((hint for text, hint in hints.items() if text in message), "")
    print_setup_step("FAILED", message, hint)


def read_credentials(filename: str) -> Dict[str, str]:
    """Read the key file downloaded from OPNsense."""
    with open(filename, encoding="utf-8") as file:
        entries = (line.partition("=") for line in file)
        return {name.strip(): value.strip() for name, _, value in entries}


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


def threshold_type(value: str) -> float:
    """Reject nan, which would never alert."""
    try:
        threshold = float(value)
    except ValueError:
        threshold = math.nan
    if not math.isfinite(threshold):
        raise argparse.ArgumentTypeError(f"invalid threshold '{value}'")

    return threshold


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
        "--credentials-file",
        metavar="FILE",
        help="File with the API key and secret, as downloaded from the OPNsense user manager",
    )
    api_opts.add_argument(
        "--api-key",
        help="API key, defaults to $OPNSENSE_API_KEY. "
        "Visible in the process list, prefer --credentials-file",
    )
    api_opts.add_argument(
        "--api-secret",
        help="API secret, defaults to $OPNSENSE_API_SECRET. "
        "Visible in the process list, prefer --credentials-file",
    )
    api_opts.add_argument(
        "-t",
        "--timeout",
        dest="timeout",
        type=timeout_type,
        default=CHECK_API_TIMEOUT,
        help=f"API request timeout in seconds (default: {CHECK_API_TIMEOUT})",
    )
    tls_opts = api_opts.add_mutually_exclusive_group()
    tls_opts.add_argument(
        "--ca-file",
        dest="api_ca_file",
        metavar="FILE",
        help="Verify the HTTPS certificate with the CA certificates in this PEM file",
    )
    tls_opts.add_argument(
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
        help="Mode to use.",
    )
    check_opts.add_argument(
        "--check-setup",
        action="store_true",
        default=False,
        help="Test the connection and the privileges of the API user for all modes, or for --mode",
    )
    check_opts.add_argument(
        "-w",
        "--warning",
        dest="threshold_warning",
        type=threshold_type,
        help="Warning threshold for check value",
    )
    check_opts.add_argument(
        "-c",
        "--critical",
        dest="threshold_critical",
        type=threshold_type,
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

    check_opts.add_argument(
        "--expected-carp-state",
        choices=("master", "backup"),
        help="Warn in --mode carp if an address is in another state",
    )

    options = p.parse_args(argv)

    options.filter = split_list(options.filter)
    options.include = split_list(options.include)

    try:
        options.filter_regex = re.compile(options.filter_regex) if options.filter_regex else None
    except re.error as e:
        p.error(f"--filter-regex is not a valid regular expression: {e}")

    if not options.mode and not options.check_setup:
        p.error("the following arguments are required: -m/--mode")

    load_credentials(p, options)
    validate_ca_file(p, options)
    if options.mode:
        validate_thresholds(p, options)
    return options


def load_credentials(p: CheckArgumentParser, options: argparse.Namespace) -> None:
    """Complete the credentials from the file or the environment."""
    if options.credentials_file is not None:
        if options.api_key or options.api_secret:
            p.error("--credentials-file can not be combined with --api-key and --api-secret")

        try:
            credentials = read_credentials(options.credentials_file)
        except (OSError, ValueError) as e:
            reason = getattr(e, "strerror", None) or "not a text file"
            p.error(f"Could not read '{options.credentials_file}': {reason}")

        options.api_key = credentials.get("key")
        options.api_secret = credentials.get("secret")
        if not options.api_key or not options.api_secret:
            p.error(f"'{options.credentials_file}' must contain the lines key=... and secret=...")
        return

    options.api_key = options.api_key or os.environ.get("OPNSENSE_API_KEY")
    options.api_secret = options.api_secret or os.environ.get("OPNSENSE_API_SECRET")
    if not options.api_key or not options.api_secret:
        p.error(
            "API key and secret are required, either with --credentials-file, "
            "$OPNSENSE_API_KEY and $OPNSENSE_API_SECRET or --api-key and --api-secret"
        )


def validate_ca_file(p: CheckArgumentParser, options: argparse.Namespace) -> None:
    """Exit with an error if the CA file is not usable."""
    if options.api_ca_file is None:
        return

    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(options.api_ca_file)
    except ssl.SSLError:
        p.error(f"CA file '{options.api_ca_file}' does not contain valid certificates")
    except OSError as e:
        p.error(f"Could not read CA file '{options.api_ca_file}': {e.strerror}")


def validate_thresholds(p: CheckArgumentParser, options: argparse.Namespace) -> None:
    """Exit with an error if the thresholds do not fit the mode or each other."""
    mode = CHECKS[options.mode]
    if mode.defaults is None:
        if (options.threshold_warning, options.threshold_critical) != (None, None):
            p.error(f"--mode {options.mode} does not support --warning and --critical")
        return

    warning, critical = mode.thresholds(options)
    if None in (warning, critical):
        return
    if warning < critical if mode.lower else warning > critical:
        order = "above" if mode.lower else "below"
        p.error(
            f"The critical threshold must not be {order} the warning threshold"
            f" (warning: {warning}, critical: {critical})"
        )


def main() -> None:
    """Run the check command."""
    try:
        options = parse_args()
        if options.api_insecure:
            urllib3.disable_warnings(category=InsecureRequestWarning)

        if options.check_setup:
            check_setup(options)

        CHECKS[options.mode](options).check()
    except Exception as e:  # a check plugin must never exit with a traceback
        exit_with_state(CheckState.UNKNOWN, f"Unhandled error: {e}")


if __name__ == "__main__":
    main()
