"""Tunnels: tools and open ports used to reach other PCs through this one."""
from threat_detector import Finding, stem


class PivotDetector:
    def __init__(self):
        self.pivot_tools = {
            "chisel": ("CRITICAL", "Chisel (HTTP tunnel)"),
            "ligolo-ng": ("CRITICAL", "Ligolo-ng (network tunnel)"),
            "ligolo": ("CRITICAL", "Ligolo (network tunnel)"),
            "socat": ("CRITICAL", "socat (relay)"),
            "proxychains": ("CRITICAL", "ProxyChains (hides where traffic comes from)"),
            "proxychains4": ("CRITICAL", "ProxyChains (hides where traffic comes from)"),
            # Many admins use this one for normal work, so it is only a warning
            "plink": ("WARNING", "PuTTY Link (SSH tunnel)"),
        }
        self.tunnel_ports = {1080, 3128, 8080, 9050}

    def check_tool(self, proc_name):
        found = self.pivot_tools.get(stem(proc_name))
        return Finding(found[0], f"Tunnel tool: {found[1]}", "T1572") if found else None

    def check_listener(self, address, port):
        """An open proxy port that other PCs can reach. Ports open only to this PC itself are normal."""
        if port not in self.tunnel_ports or address.startswith("127.") or address == "::1":
            return None
        return Finding("WARNING", f"Port {port} is open to the network, often used for proxies and tunnels", "T1090")
