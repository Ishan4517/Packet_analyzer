#!/usr/bin/env python3
"""
DPI Engine - Main entry point for Deep Packet Inspection
"""
import sys
import logging
import argparse
from dpi_engine import DPIEngine

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def main():
    """Main entry point"""
    print("\n")
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║                    DPI ENGINE v1.0                            ║")
    print("║               Deep Packet Inspection System                   ║")
    print("╚══════════════════════════════════════════════════════════════╝\n")
    
    # Parse command-line arguments
    parser = argparse.ArgumentParser(
        description="Deep Packet Inspection Engine"
    )
    parser.add_argument("input_file", help="Input PCAP file to process")
    parser.add_argument("output_file", help="Output PCAP file to write")
    parser.add_argument("--rules", help="Rules file (JSON format)")
    parser.add_argument("--lbs", type=int, default=2, help="Number of load balancers")
    parser.add_argument("--fps", type=int, default=2, help="FPs per load balancer")
    parser.add_argument("--verbose", action="store_true", help="Verbose logging")
    parser.add_argument("--block-ip", help="Block an IP address")
    parser.add_argument("--block-app", help="Block an application")
    
    args = parser.parse_args()
    
    # Create engine config
    config = DPIEngine.Config()
    config.num_load_balancers = args.lbs
    config.fps_per_lb = args.fps
    config.rules_file = args.rules
    config.verbose = args.verbose
    
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Create and initialize engine
    engine = DPIEngine(config)
    
    if not engine.initialize():
        logger.error("Failed to initialize DPI Engine")
        return 1
    
    # Add runtime blocking rules
    if args.block_ip:
        engine.block_ip(args.block_ip)
    
    if args.block_app:
        engine.block_app_by_name(args.block_app)
    
    # Process file
    if not engine.process_file(args.input_file, args.output_file):
        logger.error("Failed to process file")
        return 1
    
    logger.info("Processing complete")
    return 0


if __name__ == "__main__":
    sys.exit(main())
