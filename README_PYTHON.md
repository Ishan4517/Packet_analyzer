# DPI Engine - Python Version

This is a complete Python conversion of the C++ Deep Packet Inspection (DPI) Engine for network traffic analysis and filtering.

## Overview

The DPI Engine is a high-performance packet inspection system that:

- **Reads PCAP files** - Captures network traffic from pcap files
- **Parses packets** - Extracts Ethernet, IP, TCP/UDP headers
- **Identifies applications** - Uses SNI extraction for HTTPS traffic detection
- **Classifies flows** - Maintains connection state and classification
- **Filters traffic** - Blocks packets based on IP addresses and applications
- **Writes output PCAP** - Generates filtered capture files

## Features

### Network Protocol Support
- **Ethernet** - MAC address parsing
- **IPv4** - IP address and TTL handling
- **TCP/UDP** - Port-based classification
- **TLS/HTTPS** - SNI (Server Name Indication) extraction
- **HTTP** - Host header detection
- **DNS** - Basic support

### Application Detection
Automatically detects popular applications:
- Google, YouTube, Facebook, Instagram
- Twitter, Netflix, Amazon, Microsoft, Apple
- WhatsApp, Telegram, TikTok, Spotify
- Zoom, Discord, GitHub, Cloudflare

### Rule System
- Block traffic by IP address
- Block traffic by application type
- JSON-based rule configuration
- Runtime rule modification

### Connection Tracking
- Flow-based tracking using 5-tuple (src IP, dst IP, src port, dst port, protocol)
- Connection state management (NEW → ESTABLISHED → CLASSIFIED → BLOCKED/CLOSED)
- Per-flow statistics (packets, bytes sent/received)
- Automatic timeout of inactive connections

## Project Structure

```
├── types.py                 # Data structures and enums
├── pcap_io.py              # PCAP file reading/writing
├── packet_parser.py        # Packet parsing using Scapy
├── sni_extractor.py        # TLS/HTTP header extraction
├── connection_tracker.py    # Connection/flow tracking
├── rule_manager.py         # Blocking rules management
├── dpi_engine.py          # Main DPI engine
├── main.py                # Simple packet analyzer CLI
├── dpi_main.py            # DPI engine CLI
├── requirements.txt        # Python dependencies
└── README.md              # This file
```

## Installation

### Prerequisites
- Python 3.8+
- pip (Python package manager)

### Setup

```bash
# Create virtual environment (recommended)
python -m venv venv
source venv/Scripts/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

## Usage

### Simple Packet Analysis

Display packet information from a PCAP file:

```bash
python main.py capture.pcap
python main.py capture.pcap 10  # Only show first 10 packets
```

### DPI Engine - Packet Filtering

Process a PCAP file through the DPI engine:

```bash
# Basic usage
python dpi_main.py input.pcap output.pcap

# With rules file
python dpi_main.py input.pcap output.pcap --rules rules.json

# Block a specific IP
python dpi_main.py input.pcap output.pcap --block-ip 192.168.1.1

# Block an application
python dpi_main.py input.pcap output.pcap --block-app YOUTUBE

# Verbose output
python dpi_main.py input.pcap output.pcap --verbose
```

### Rules File Format (JSON)

Create a `rules.json` file to define blocking rules:

```json
{
  "blocked_ips": [
    "192.168.1.100",
    "10.0.0.50"
  ],
  "blocked_apps": [
    "YOUTUBE",
    "FACEBOOK",
    "NETFLIX"
  ]
}
```

Then use it:

```bash
python dpi_main.py input.pcap output.pcap --rules rules.json
```

## Core Components

### Types (`types.py`)
- **FiveTuple** - Connection identifier (src IP, dst IP, src port, dst port, protocol)
- **AppType** - Enumeration of application types
- **ConnectionState** - Connection lifecycle states
- **ParsedPacket** - Human-readable packet representation
- **Connection** - Active flow tracking object

### Packet I/O (`pcap_io.py`)
- **PcapReader** - Read PCAP files (uses Scapy's rdpcap)
- **PcapWriter** - Write PCAP files (uses Scapy's wrpcap)

### Packet Parsing (`packet_parser.py`)
- **PacketParser** - Parse packets using Scapy layers
- Methods for MAC, IP, TCP/UDP header extraction
- Pretty-print packet summaries

### SNI Extraction (`sni_extractor.py`)
- **SNIExtractor** - Extract Server Name Indication from TLS handshakes
- **HTTPHostExtractor** - Extract Host header from HTTP requests
- Manual TLS ClientHello parsing (doesn't require full TLS library)

### Connection Tracking (`connection_tracker.py`)
- **ConnectionTracker** - Track flows within a fast path
- **GlobalConnectionTable** - Aggregate statistics across all trackers
- Thread-safe connection state management
- Automatic connection cleanup

### Rule Management (`rule_manager.py`)
- **RuleManager** - Manage blocking rules
- Load/save rules from JSON
- Thread-safe rule checking
- Block decisions based on IP or application

### DPI Engine (`dpi_engine.py`)
- **DPIEngine** - Main orchestrator
- Configuration management
- Packet processing pipeline
- Integration of all components

## Example Workflow

1. **Capture traffic** using Wireshark or tcpdump:
   ```bash
   tcpdump -i eth0 -w capture.pcap
   ```

2. **Create rules** (optional):
   ```json
   {
     "blocked_apps": ["YOUTUBE", "NETFLIX"],
     "blocked_ips": []
   }
   ```

3. **Run DPI Engine**:
   ```bash
   python dpi_main.py capture.pcap filtered.pcap --rules rules.json
   ```

4. **Analyze output** in Wireshark:
   ```bash
   wireshark filtered.pcap
   ```

## Understanding the Output

When running the simple packet analyzer, you'll see output like:

```
========== Packet #1 ==========
Time: 2024-01-15 10:23:45.123456

[IPv4]
  Source IP:      192.168.1.100
  Destination IP: 8.8.8.8
  Protocol:       TCP
  TTL:            64

[TCP]
  Source Port:      54321
  Destination Port: 443
  Sequence Number:  1234567890
  Ack Number:       9876543210
  Flags:            SYN,ACK

[Payload]
  Length: 1452 bytes
  Preview: 17 03 03 05 bc 1f 8e 95 ...
```

## Architecture Differences: C++ vs Python

### Similarities
- Same packet parsing logic
- Same application classification
- Same rule-based filtering
- Same connection tracking

### Differences
- **Multi-threading**: C++ uses explicit thread management; Python uses `threading.Thread` with GIL considerations
- **Packet handling**: C++ uses raw byte parsing; Python uses Scapy abstractions
- **Memory**: Python has automatic memory management vs C++ manual management
- **Performance**: C++ version is faster; Python is more maintainable

### Threading Model (Simplified)

The original C++ version uses:
- 2 Load Balancer threads (distribute packets)
- 4 Fast Path threads (process packets in parallel)
- Output queue and writer thread

The Python version simplifies this to:
- Single-threaded processing (can be extended with threading/queues)
- Same filtering logic and statistics

This can be extended to use Python's `queue.Queue` and threading for performance:

```python
from concurrent.futures import ThreadPoolExecutor
import queue

# Would add multi-threaded processing here
```

## Generating Test PCAP Files

Use the included `generate_test_pcap.py` to create test captures:

```bash
# If migrating this from C++
python generate_test_pcap.py output.pcap
```

## Performance Considerations

- **Scapy overhead**: Scapy is slower than raw C++ parsing
- **GIL limitation**: Python's Global Interpreter Lock limits true parallelism
- **Memory usage**: Python uses more memory than optimized C++

For large-scale production use, the C++ version is recommended. The Python version is ideal for:
- Rapid prototyping
- Rule development and testing
- Learning network protocols
- Integration with other Python tools

## Extending the Engine

### Add Custom Application Detection

```python
# In dpi_engine.py _classify_app_from_sni()
elif 'myapp' in sni_lower:
    return AppType.CUSTOM_APP  # First add to AppType enum
```

### Add New Protocol Support

```python
# In packet_parser.py
from scapy.all import ICMP

if ICMP in packet:
    icmp = packet[ICMP]
    parsed.has_icmp = True
    parsed.icmp_type = icmp.type
```

### Implement Multi-threading

```python
# In dpi_engine.py
from concurrent.futures import ThreadPoolExecutor

with ThreadPoolExecutor(max_workers=4) as executor:
    futures = [executor.submit(process_packet, pkt) for pkt in packets]
```

## Troubleshooting

### "No module named scapy"
```bash
pip install scapy
```

### "Could not open PCAP file"
- Check file path is correct
- Ensure file has read permissions
- Verify it's a valid PCAP file (magic: `d4 c3 b2 a1` or `a1 b2 c3 d4`)

### SNI Not Extracted
- Make sure traffic is HTTPS (port 443)
- Some packets may be mid-flow and not include ClientHello
- Check TLS version compatibility

## License

Same as original C++ project

## Related Documentation

- Scapy documentation: https://scapy.readthedocs.io/
- PCAP format: https://www.tcpdump.org/papers/sniffing-faq.html
- TLS protocol: https://tools.ietf.org/html/rfc5246
- Network protocols: https://en.wikipedia.org/wiki/OSI_model
