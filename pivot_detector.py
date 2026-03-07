import psutil

class PivotDetector:
    def __init__(self):
        # Tools specifically used for pivoting/tunneling in OSCP labs
        self.pivot_tools = {
            "chisel.exe": "Chisel (HTTP Tunneling)",
            "ligolo-ng.exe": "Ligolo-ng (Gvisor-based Pivot)",
            "plink.exe": "PuTTY Link (SSH Tunneling)",
            "socat.exe": "Relay/Pivot Tool",
            "proxychains": "ProxyChains (Traffic Redirection)"
        }
        
        # Ports typically used for creating "Pivot Chains"
        self.tunnel_ports = [1080, 8080, 3128, 9050]

    def detect_lateral_movement(self, proc_name, connections):
        """Analyzes network behavior for tunneling signatures."""
        # 1. Check for specific binary execution
        if proc_name.lower() in self.pivot_tools:
            return f"CRITICAL: {self.pivot_tools[proc_name.lower()]} detected"

        # 2. Check for "Internal Listening" 
        # Hackers often open a port on a compromised machine to tunnel traffic
        for conn in connections:
            if conn.status == 'LISTEN' and conn.laddr.port in self.tunnel_ports:
                return f"WARNING: Potential Tunnel/Proxy listener on port {conn.laddr.port}"
        
        return None