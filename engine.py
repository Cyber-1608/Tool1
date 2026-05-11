import hashlib
import collections
import requests
from scapy.all import IP, TCP, UDP, Ether, ARP, load_layer

# Explicitly load TLS for Scapy
try:
    load_layer("tls")
    from scapy.layers.tls.all import TLS
    from scapy.layers.tls.handshake import TLSClientHello
except:
    TLS = None
    TLSClientHello = None

class JA3Scanner:
    @staticmethod
    def calculate_ja3(packet):
        # Ensure we have TLS and it's a ClientHello
        if not TLSClientHello or not packet.haslayer(TLSClientHello):
            return None
        
        try:
            ch = packet[TLSClientHello]
            
            # JA3 format: Version, Ciphers, Extensions, EllipticCurves, EllipticCurvePointFormats
            tls_version = str(ch.version)
            
            # Ciphers (convert to list of strings)
            ciphers = "-".join([str(c) for c in getattr(ch, "ciphers", [])])
            
            extensions = ""
            curves = ""
            points = ""
            
            if hasattr(ch, "extensions"):
                ext_list = []
                for ext in ch.extensions:
                    etype = getattr(ext, "type", None)
                    if etype is not None:
                        ext_list.append(str(etype))
                        # 10 = supported_groups (curves)
                        if etype == 10 and hasattr(ext, "groups"):
                            curves = "-".join([str(g) for g in ext.groups])
                        # 11 = ec_point_formats
                        if etype == 11 and hasattr(ext, "ec_point_formats"):
                            points = "-".join([str(f) for f in ext.ec_point_formats])
                extensions = "-".join(ext_list)

            ja3_string = f"{tls_version},{ciphers},{extensions},{curves},{points}"
            return hashlib.md5(ja3_string.encode()).hexdigest()
        except Exception as e:
            # Silence errors in background processing
            return None

class ThreatIntel:
    _cache = {}
    
    @staticmethod
    def get_ip_info(ip):
        if ip in ThreatIntel._cache:
            return ThreatIntel._cache[ip]
        try:
            # Use a more reliable timeout and check
            response = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
            if response.status_code == 200:
                data = response.json()
                if data.get("status") == "success":
                    info = {"country": data.get("country"), "isp": data.get("isp")}
                    ThreatIntel._cache[ip] = info
                    return info
        except:
            pass
        return None

class ThreatMonitor:
    def __init__(self, spike_threshold=2000000):
        self.ip_traffic = collections.defaultdict(int)
        self.spike_threshold = spike_threshold
        self.flagged_ips = set()

    def update(self, dst_ip, length):
        if not (dst_ip.startswith("192.168.") or dst_ip.startswith("10.") or dst_ip.startswith("172.16.")):
            self.ip_traffic[dst_ip] += length
            if self.ip_traffic[dst_ip] > self.spike_threshold:
                if dst_ip not in self.flagged_ips:
                    self.flagged_ips.add(dst_ip)
                    return True
        return False
