import json
import subprocess
import sys
import webbrowser
from ipaddress import IPv4Interface
from pathlib import Path

from waitress import create_server

from app import create_app


def lan_interface():
    query = r"""
$ErrorActionPreference = 'Stop'
$addresses = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | ForEach-Object {
    $adapter = $_
    $kind = if ($adapter.PhysicalMediaType -match '802\.11|Wireless LAN' -or
                $adapter.NdisPhysicalMedium -in @(1, 9)) { 'wifi' }
            elseif ($adapter.PhysicalMediaType -match '802\.3|Ethernet' -or
                    $adapter.NdisPhysicalMedium -eq 14) { 'ethernet' }
    if ($kind) {
        Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.AddressState -eq 'Preferred' } | ForEach-Object {
                [pscustomobject]@{IPAddress=$_.IPAddress; PrefixLength=$_.PrefixLength; Kind=$kind}
            }
    }
})
ConvertTo-Json -InputObject $addresses -Compress
"""
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", query],
        check=True, capture_output=True, timeout=15,
    )
    by_kind = {"ethernet": [], "wifi": []}
    for entry in json.loads(result.stdout):
        interface = IPv4Interface(f"{entry['IPAddress']}/{entry['PrefixLength']}")
        if not (
            interface.ip.is_loopback or interface.ip.is_link_local or interface.ip.is_unspecified
            or interface.network.prefixlen == 0
        ):
            by_kind[entry["Kind"]].append(interface)
    interfaces = by_kind["ethernet"] or by_kind["wifi"]
    if not interfaces:
        raise RuntimeError("No active Ethernet or Wi-Fi IPv4 address found.")
    if len(interfaces) == 1:
        return interfaces[0]
    for number, interface in enumerate(interfaces, 1):
        print(f"  {number}. {interface}", flush=True)
    choice = input("Choose the LAN address number (Enter to cancel): ").strip()
    if not choice.isdecimal() or not 1 <= int(choice) <= len(interfaces):
        raise RuntimeError("LAN address not selected.")
    return interfaces[int(choice) - 1]


def main():
    interface = lan_interface()
    host = str(interface.ip)
    config = {
        "CLIENT_NETWORK": str(interface.network),
        "LAN_DEMO": True,
        # Keep the former Wi-Fi mode's database and leave local-only data private.
        "DATABASE": str(Path(__file__).resolve().parent / "instance" / "wifi-demo.sqlite3"),
        "SESSION_COOKIE_NAME": "office_board_wifi_demo",
        "SESSION_COOKIE_SECURE": False,
        "TRUSTED_HOSTS": [host],
    }
    server = create_server(create_app(config), host=host, port=8080)
    url = f"http://{host}:8080"
    print(f"Office Board: {url}", flush=True)
    print("Share this address only with approved LAN users. HTTP: use test accounts only.",
          flush=True)
    print("Keep this window open. Press Ctrl+C to stop.", flush=True)
    try:
        webbrowser.open(url)
    except (OSError, webbrowser.Error):
        pass  # The address above can still be opened manually.
    server.run()


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Startup error: {error}", file=sys.stderr)
        sys.exit(1)
