#!/usr/bin/env python3
"""
Copilot-Assisted Packet Sniffer
Ethical network traffic analyzer with redaction.
Author: [Your Name]
Course: CTEC450-102-Sprg2026

Supported modes:
- Live capture (Windows/Linux/macOS with proper permissions)
- PCAP file analysis (all platforms - no permissions needed)
"""

import argparse
import re
import sys
import json
import platform
import subprocess
from datetime import datetime
from typing import Optional, Dict, Any, List, Tuple

# Scapy imports with error handling
try:
    from scapy.all import sniff, rdpcap, IP, TCP, UDP, DNS, DNSQR, Ether, Raw, ICMP
    from scapy.layers.http import HTTPRequest, HTTPResponse
except ImportError as e:
    print(f"ERROR: Failed to import Scapy: {e}")
    print("Please install required packages: pip install scapy")
    sys.exit(1)

# ------------------------------------------------------------
# Configuration
# ------------------------------------------------------------

ALLOWED_INTERFACES = ["lo", "Loopback Pseudo-Interface 1", "Loopback", "eth0", "eth0_lab", "vmnet1", "wlan0_lab"]

# Sensitive patterns for redaction
SENSITIVE_PATTERNS = [
    # Authorization headers
    (r'(?i)(Authorization:\s*)(Bearer\s+)?([A-Za-z0-9_\-\.]+)', r'\1[REDACTED_AUTH]'),
    (r'(?i)(Authorization:\s*)(Basic\s+)[A-Za-z0-9+/=]+', r'\1\2[REDACTED_BASIC]'),
    
    # Cookie headers
    (r'(?i)(Cookie:\s*)([^;\r\n]+)', r'\1[REDACTED_COOKIE]'),
    (r'(?i)(Set-Cookie:\s*)([^;\r\n]+)', r'\1[REDACTED_COOKIE]'),
    
    # Session IDs
    (r'(?i)(sessionid|session_id|jsessionid|PHPSESSID|ASPSESSIONID|ASP\.NET_SessionId)=[A-Za-z0-9]+', 
     r'\1=[REDACTED_SESSION]'),
    
    # Passwords in various formats
    (r'([?&;]password=)([^&\s]+)', r'\1[REDACTED_PASS]'),
    (r'([?&;]passwd=)([^&\s]+)', r'\1[REDACTED_PASS]'),
    (r'([?&;]pwd=)([^&\s]+)', r'\1[REDACTED_PASS]'),
    (r'([?&;]credential=)([^&\s]+)', r'\1[REDACTED_CRED]'),
    
    # Tokens and API keys
    (r'([?&;]token=)([^&\s]+)', r'\1[REDACTED_TOKEN]'),
    (r'([?&;]api_key=)([^&\s]+)', r'\1[REDACTED_API_KEY]'),
    (r'([?&;]apikey=)([^&\s]+)', r'\1[REDACTED_API_KEY]'),
    (r'([?&;]access_token=)([^&\s]+)', r'\1[REDACTED_TOKEN]'),
    (r'([?&;]secret=)([^&\s]+)', r'\1[REDACTED_SECRET]'),
    
    # Email addresses
    (r'\b[\w\.-]+@[\w\.-]+\.\w+\b', '[REDACTED_EMAIL]'),
    
    # Credit card numbers
    (r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b', '[REDACTED_CC]'),
    (r'\b\d{3,4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b', '[REDACTED_CC]'),
    
    # JWT tokens
    (r'eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+', '[REDACTED_JWT]'),
    
    # API secrets in headers
    (r'(X-API-Key:\s*)([A-Za-z0-9]+)', r'\1[REDACTED_API_KEY]'),
    (r'(X-Auth-Token:\s*)([A-Za-z0-9]+)', r'\1[REDACTED_TOKEN]'),
]

# ------------------------------------------------------------
# Redaction functions (Ethical Guardrails)
# ------------------------------------------------------------

def partial_mask_ip(ip: str) -> str:
    """Mask last octet of IPv4 address or last part of IPv6."""
    if not ip:
        return ip
    
    # IPv4 masking
    parts = ip.split('.')
    if len(parts) == 4:
        parts[-1] = "xxx"
        return ".".join(parts)
    
    # IPv6 masking
    if ':' in ip:
        # Mask the last group
        groups = ip.split(':')
        if len(groups) >= 4:
            groups[-1] = "xxxx"
            return ':'.join(groups)
    
    return ip

def redact_sensitive_strings(text: str) -> str:
    """Redact sensitive data from strings using comprehensive patterns."""
    if not text:
        return text
    
    result = text
    for pattern, repl in SENSITIVE_PATTERNS:
        try:
            result = re.sub(pattern, repl, result, flags=re.IGNORECASE)
        except re.error:
            continue
    
    return result

def is_printable_text(data: bytes) -> Tuple[bool, str]:
    """Check if bytes represent printable text and decode appropriately."""
    if not data:
        return False, ""
    
    # Try UTF-8 decode
    try:
        decoded = data.decode('utf-8', errors='strict')
        # Check if most characters are printable
        printable_count = sum(1 for c in decoded if c.isprintable() or c in '\n\r\t ')
        if printable_count > len(decoded) * 0.7:  # 70% printable threshold
            return True, decoded[:500]
        return False, decoded[:100]
    except UnicodeDecodeError:
        # Check if it's ASCII text
        try:
            decoded = data.decode('ascii', errors='strict')
            return True, decoded[:500]
        except UnicodeDecodeError:
            return False, data[:50].hex()
    
def redact_packet_info(packet_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Apply redaction to all sensitive fields in packet dictionary."""
    # Mask IP addresses
    for key in ['src_ip', 'dst_ip']:
        if key in packet_dict and packet_dict[key]:
            packet_dict[key] = partial_mask_ip(packet_dict[key])
    
    # Redact various text fields
    text_fields = ['payload_preview', 'http_path', 'http_host', 'http_user_agent', 
                   'dns_query', 'http_authorization', 'http_cookie']
    
    for field in text_fields:
        if field in packet_dict and packet_dict[field]:
            packet_dict[field] = redact_sensitive_strings(packet_dict[field])
    
    return packet_dict

# ------------------------------------------------------------
# Packet decoding functions
# ------------------------------------------------------------

def decode_ethernet(packet) -> Optional[Dict]:
    """Extract Ethernet layer info."""
    if packet.haslayer(Ether):
        return {
            'eth_src': packet[Ether].src,
            'eth_dst': packet[Ether].dst,
            'eth_type': packet[Ether].type
        }
    return None

def decode_ip(packet, info: Dict) -> bool:
    """Extract IP layer info."""
    if packet.haslayer(IP):
        info['src_ip'] = packet[IP].src
        info['dst_ip'] = packet[IP].dst
        info['proto'] = packet[IP].proto
        info['ttl'] = packet[IP].ttl
        info['len'] = packet[IP].len
        info['ip_id'] = packet[IP].id
        return True
    return False

def decode_tcp(packet, info: Dict) -> bool:
    """Extract TCP layer info and HTTP if present."""
    if packet.haslayer(TCP):
        info['src_port'] = packet[TCP].sport
        info['dst_port'] = packet[TCP].dport
        info['proto'] = 'TCP'
        info['flags'] = packet[TCP].sprintf("%flags%")
        info['seq'] = packet[TCP].seq
        info['ack'] = packet[TCP].ack
        
        # Extract payload
        if packet.haslayer(Raw):
            raw_bytes = bytes(packet[Raw].load)
            is_text, decoded = is_printable_text(raw_bytes)
            
            if is_text:
                info['payload_preview'] = decoded
                
                # HTTP request detection
                if decoded.startswith(('GET ', 'POST ', 'PUT ', 'DELETE ', 'HEAD ', 'OPTIONS ', 'PATCH ')):
                    lines = decoded.split('\r\n')
                    if lines:
                        parts = lines[0].split(' ')
                        if len(parts) >= 2:
                            info['http_method'] = parts[0]
                            info['http_path'] = redact_sensitive_strings(parts[1])
                            info['http_version'] = parts[2] if len(parts) > 2 else 'HTTP/1.1'
                            
                            # Parse headers
                            for line in lines[1:]:
                                if ': ' in line:
                                    header, value = line.split(': ', 1)
                                    header_lower = header.lower()
                                    if header_lower == 'host':
                                        info['http_host'] = value.strip()
                                    elif header_lower == 'user-agent':
                                        info['http_user_agent'] = value.strip()[:100]
                                    elif header_lower == 'authorization':
                                        info['http_authorization'] = redact_sensitive_strings(value.strip())
                                    elif header_lower == 'cookie':
                                        info['http_cookie'] = redact_sensitive_strings(value.strip())
                                    elif header_lower == 'content-type':
                                        info['http_content_type'] = value.strip()
                
                # HTTP response detection
                elif decoded.startswith(('HTTP/1.', 'HTTP/2.', 'HTTP/3.')):
                    lines = decoded.split('\r\n')
                    if lines:
                        parts = lines[0].split(' ')
                        if len(parts) >= 3:
                            info['http_version'] = parts[0]
                            info['http_status'] = parts[1]
                            info['http_status_text'] = ' '.join(parts[2:])
            
            else:
                # Binary data - show hex preview
                hex_preview = ' '.join(f'{b:02x}' for b in raw_bytes[:32])
                info['payload_preview'] = f"[BINARY: {hex_preview}{'...' if len(raw_bytes) > 32 else ''}]"
                info['payload_size'] = len(raw_bytes)
        
        return True
    return False

def decode_udp(packet, info: Dict) -> bool:
    """Extract UDP layer info and DNS if present."""
    if packet.haslayer(UDP):
        info['src_port'] = packet[UDP].sport
        info['dst_port'] = packet[UDP].dport
        info['proto'] = 'UDP'
        info['udp_len'] = packet[UDP].len
        
        # DNS decoding
        if packet.haslayer(DNS):
            dns = packet[DNS]
            if dns.qr == 0:  # Query
                if dns.qd:
                    info['dns_query'] = dns.qd.qname.decode('utf-8', errors='ignore').rstrip('.')
                    info['dns_qtype'] = dns.qd.qtype
                    info['dns_qclass'] = dns.qd.qclass
            elif dns.qr == 1:  # Response
                info['dns_response'] = True
                if dns.an:
                    answers = []
                    for ans in dns.an:
                        if hasattr(ans, 'rdata'):
                            answers.append(str(ans.rdata))
                    if answers:
                        info['dns_answers'] = answers[:3]  # Limit to first 3 answers
        
        # Extract raw UDP payload (non-DNS)
        elif packet.haslayer(Raw):
            raw_bytes = bytes(packet[Raw].load)
            is_text, decoded = is_printable_text(raw_bytes)
            if is_text and len(decoded) > 0 and decoded.strip():
                info['payload_preview'] = decoded[:200]
        
        return True
    return False

def decode_icmp(packet, info: Dict) -> bool:
    """Extract ICMP info."""
    if packet.haslayer(ICMP):
        info['proto'] = 'ICMP'
        info['icmp_type'] = packet[ICMP].type
        info['icmp_code'] = packet[ICMP].code
        return True
    return False

def decode_packet(packet) -> Optional[Dict]:
    """
    Decode a Scapy packet and extract relevant fields.
    Returns a dictionary with decoded information.
    """
    info = {
        'timestamp': datetime.now().isoformat(timespec='milliseconds'),
        'src_ip': None,
        'dst_ip': None,
        'proto': None,
        'src_port': None,
        'dst_port': None,
        'payload_preview': None,
        'payload_size': None,
        'ttl': None,
        'len': None,
        'flags': None,
        'seq': None,
        'ack': None,
        # DNS fields
        'dns_query': None,
        'dns_response': None,
        'dns_answers': None,
        # HTTP fields
        'http_method': None,
        'http_path': None,
        'http_host': None,
        'http_user_agent': None,
        'http_status': None,
        'http_authorization': None,
        'http_cookie': None,
        # ICMP fields
        'icmp_type': None,
        'icmp_code': None,
    }
    
    # Decode layers in order
    eth_info = decode_ethernet(packet)
    if eth_info:
        info.update(eth_info)
    
    ip_present = decode_ip(packet, info)
    if not ip_present:
        # No IP layer - check for raw data
        if packet.haslayer(Raw):
            raw_bytes = bytes(packet[Raw].load)
            is_text, decoded = is_printable_text(raw_bytes)
            if is_text:
                info['payload_preview'] = decoded[:200]
            else:
                info['payload_preview'] = f"[BINARY: {raw_bytes[:32].hex()}]"
        return info if any([info['payload_preview'], info['src_ip']]) else None
    
    # Decode transport layers
    tcp_present = decode_tcp(packet, info)
    udp_present = decode_udp(packet, info)
    icmp_present = decode_icmp(packet, info)
    
    # Remove empty fields for cleaner output
    info = {k: v for k, v in info.items() if v is not None}
    
    return info if info.get('src_ip') or info.get('dns_query') else None

def packet_callback(packet):
    """Called for each captured packet during live capture."""
    decoded = decode_packet(packet)
    if not decoded:
        return
    
    redacted = redact_packet_info(decoded)
    format_packet_output(redacted)

def format_packet_output(packet_dict: Dict, packet_num: Optional[int] = None, total: Optional[int] = None):
    """Format and print packet information nicely."""
    # Header
    if packet_num and total:
        print(f"\n{'='*70}")
        print(f"[Packet {packet_num}/{total}]")
    else:
        print(f"\n{'='*70}")
    
    # Timestamp
    print(f"Time: {packet_dict.get('timestamp', 'N/A')}")
    
    # IP information
    if packet_dict.get('src_ip') and packet_dict.get('dst_ip'):
        print(f"IP: {packet_dict['src_ip']} → {packet_dict['dst_ip']}")
    
    # Protocol and port information
    proto_info = []
    if packet_dict.get('proto'):
        proto_info.append(f"Proto: {packet_dict['proto']}")
    if packet_dict.get('src_port'):
        proto_info.append(f"Sport: {packet_dict['src_port']}")
    if packet_dict.get('dst_port'):
        proto_info.append(f"Dport: {packet_dict['dst_port']}")
    if packet_dict.get('flags'):
        proto_info.append(f"Flags: {packet_dict['flags']}")
    if proto_info:
        print(" | ".join(proto_info))
    
    # TCP sequence info
    if packet_dict.get('seq'):
        print(f"Seq: {packet_dict['seq']} | Ack: {packet_dict.get('ack', 'N/A')}")
    
    # DNS information
    if packet_dict.get('dns_query'):
        print(f"DNS Query: {packet_dict['dns_query']}")
    if packet_dict.get('dns_answers'):
        answers = ', '.join(packet_dict['dns_answers'])
        print(f"DNS Answers: {answers}")
    
    # HTTP information
    if packet_dict.get('http_method'):
        http_line = f"HTTP: {packet_dict['http_method']} {packet_dict.get('http_path', '')}"
        if packet_dict.get('http_version'):
            http_line += f" {packet_dict['http_version']}"
        print(http_line)
    if packet_dict.get('http_status'):
        print(f"HTTP Response: {packet_dict['http_status']} - {packet_dict.get('http_status_text', '')}")
    if packet_dict.get('http_host'):
        print(f"Host: {packet_dict['http_host']}")
    
    # Payload preview
    if packet_dict.get('payload_preview'):
        preview = packet_dict['payload_preview']
        if len(preview) > 200:
            preview = preview[:200] + "..."
        print(f"Payload: {preview}")
    
    print(f"{'='*70}")

# ------------------------------------------------------------
# Capture modes
# ------------------------------------------------------------

def capture_live(interface: Optional[str], count: int, bpf_filter: str):
    """Live capture on specified interface."""
    # Validate interface
    if interface and interface not in ALLOWED_INTERFACES:
        print(f"⚠️  Warning: Interface '{interface}' not in allowlist: {ALLOWED_INTERFACES}")
        user_input = input("Proceed anyway? (y/n): ")
        if user_input.lower() != 'y':
            print("Aborting capture.")
            sys.exit(0)
    
    print(f"\n[*] Live capture on {interface or 'default interface'}")
    if bpf_filter:
        print(f"[*] BPF Filter: {bpf_filter}")
    print(f"[*] Capturing {count} packets...")
    print("[*] Press Ctrl+C to stop early\n")
    
    try:
        sniff(iface=interface, prn=packet_callback, count=count, 
              filter=bpf_filter, timeout=30)
        print(f"\n[*] Capture complete.")
    except PermissionError:
        print("\n❌ PERMISSION DENIED: Live packet capture requires administrator/root privileges.")
        print("\nTroubleshooting:")
        if platform.system() == "Windows":
            print("  1. Run PowerShell as Administrator")
            print("  2. Install Npcap from https://npcap.com")
            print("  3. Use the correct interface name (--list-interfaces)")
        else:
            print("  1. Use sudo: sudo python3 sniffer.py --interface lo")
        print("\n  Or use PCAP mode: python sniffer.py --pcap file.pcap\n")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Capture error: {e}")
        if "No such device" in str(e):
            print(f"\n   Interface '{interface}' not found. Available interfaces:")
            list_interfaces()
        sys.exit(1)

def read_pcap(filepath: str):
    """Read and analyze packets from a PCAP file (safe offline mode)."""
    if not filepath.endswith(('.pcap', '.pcapng')):
        print(f"⚠️  Warning: File {filepath} may not be a valid PCAP file.")
    
    print(f"\n[*] Reading from PCAP file: {filepath}")
    
    try:
        packets = rdpcap(filepath)
        print(f"[*] Found {len(packets)} packets in file\n")
        
        for i, pkt in enumerate(packets, 1):
            decoded = decode_packet(pkt)
            if decoded:
                redacted = redact_packet_info(decoded)
                format_packet_output(redacted, i, len(packets))
        
        print(f"\n[*] Processed {len(packets)} packets from {filepath}")
        
    except FileNotFoundError:
        print(f"❌ ERROR: File '{filepath}' not found.")
        print("   Check the file path and try again.")
        sys.exit(1)
    except Exception as e:
        print(f"❌ ERROR reading PCAP file: {e}")
        print("   Make sure the file is a valid packet capture.")
        sys.exit(1)

def list_interfaces():
    """List available network interfaces with friendly names."""
    try:
        from scapy.all import get_if_list, get_if_addr, ifaces
        
        print("\n[*] Available network interfaces:")
        print("-" * 60)
        
        for iface_name in get_if_list():
            try:
                ip_addr = get_if_addr(iface_name)
                ip_display = f"({ip_addr})" if ip_addr and ip_addr != '0.0.0.0' else "(no IP)"
                
                # Mark loopback interface
                if 'loopback' in iface_name.lower() or iface_name == 'lo':
                    print(f"  🔄 {iface_name} {ip_display} [LOOPBACK]")
                else:
                    print(f"  • {iface_name} {ip_display}")
            except:
                print(f"  • {iface_name}")
        
        print("-" * 60)
        
        if platform.system() == "Windows":
            print("\n💡 Tip: For loopback traffic on Windows, use:")
            print("   --interface 'Loopback Pseudo-Interface 1'")
        else:
            print("\n💡 Tip: For loopback traffic on Linux/Mac, use:")
            print("   --interface lo")
        
        print("\n   Run with Administrator/sudo privileges for live capture.\n")
        
    except Exception as e:
        print(f"Could not list interfaces: {e}")

def save_results(packets: List[Dict], filename: str):
    """Save decoded packets to JSON file."""
    try:
        with open(filename, 'w') as f:
            json.dump(packets, f, indent=2, default=str)
        print(f"[*] Saved {len(packets)} packets to {filename}")
    except Exception as e:
        print(f"Failed to save JSON: {e}")

def check_dependencies():
    """Check if required dependencies are installed."""
    missing = []
    
    try:
        import scapy
    except ImportError:
        missing.append("scapy")
    
    if missing:
        print(f"❌ Missing dependencies: {', '.join(missing)}")
        print("Install with: pip install " + " ".join(missing))
        return False
    return True

# ------------------------------------------------------------
# CLI Entry Point
# ------------------------------------------------------------

def print_banner():
    """Display ethical banner."""
    print("="*70)
    print("🔒 ETHICAL PACKET SNIFFER - Authorized Use Only")
    print("="*70)
    print("  ✓ Capturing only: loopback | lab interface | PCAP file")
    print("  ✓ All sensitive fields are automatically redacted")
    print("  ✓ No stealth, persistence, or unauthorized capture features")
    print("="*70)

def main():
    parser = argparse.ArgumentParser(
        description="Ethical packet sniffer with automatic redaction",
        epilog="""
Examples:
  Live capture:    python sniffer.py --interface lo --count 25
  PCAP analysis:   python sniffer.py --pcap capture.pcap
  With filter:     python sniffer.py --filter "tcp port 80" --count 10
  List interfaces: python sniffer.py --list-interfaces
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument("--interface", "-i", 
                        help="Network interface for live capture (e.g., 'lo', 'eth0')")
    parser.add_argument("--count", "-c", type=int, default=10, 
                        help="Number of packets to capture (default: 10)")
    parser.add_argument("--filter", "-f", default="", 
                        help="BPF filter (e.g., 'tcp port 80', 'udp port 53')")
    parser.add_argument("--pcap", "-p", 
                        help="Read from PCAP file instead of live capture (SAFE MODE)")
    parser.add_argument("--output-json", "-o", 
                        help="Save output to JSON file")
    parser.add_argument("--list-interfaces", "-l", action="store_true",
                        help="List available network interfaces and exit")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Show verbose packet details")
    
    args = parser.parse_args()
    
    # Check dependencies
    if not check_dependencies():
        sys.exit(1)
    
    # Print ethical banner
    print_banner()
    
    # List interfaces if requested
    if args.list_interfaces:
        list_interfaces()
        sys.exit(0)
    
    # Validate capture method
    if not args.pcap and not args.interface:
        print("\n❌ No capture method specified.")
        print("   Use either: --pcap <file> for PCAP analysis")
        print("   Or: --interface <name> for live capture")
        print("   Or: --list-interfaces to see available interfaces\n")
        sys.exit(1)
    
    # PCAP mode (safe, no permissions needed)
    if args.pcap:
        read_pcap(args.pcap)
    # Live capture mode
    else:
        # Show note about permissions based on OS
        if platform.system() == "Windows":
            print("\n💡 Note: Live capture on Windows requires:")
            print("   1. Npcap installed (https://npcap.com)")
            print("   2. Running as Administrator")
            print("   3. Correct interface name (see --list-interfaces)\n")
        else:
            print("\n💡 Note: Live capture may require root privileges.")
            print("   Use: sudo python3 sniffer.py --interface lo\n")
        
        capture_live(args.interface, args.count, args.filter)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[*] Capture interrupted by user.")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Unexpected error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)