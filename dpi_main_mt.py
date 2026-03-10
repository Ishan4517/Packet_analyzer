#!/usr/bin/env python3
"""
Multi-threaded DPI Engine using load balancer pattern
"""
import sys
import logging
import argparse
import threading
import queue
import time
from concurrent.futures import ThreadPoolExecutor
from dpi_engine import DPIEngine
from pcap_io import PcapReader, PcapWriter
from packet_parser import PacketParser
from dpi_types import AppType

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - [%(threadName)-12s] - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class LoadBalancer:
    """Load balancer that distributes packets to fast path processors"""
    
    def __init__(self, lb_id: int, fps_per_lb: int, input_queue: queue.Queue, output_queue: queue.Queue):
        self.lb_id = lb_id
        self.fps_per_lb = fps_per_lb
        self.input_queue = input_queue
        self.output_queue = output_queue
        self.fp_queues = [queue.Queue(maxsize=1000) for _ in range(fps_per_lb)]
        self.running = False
        self.packets_processed = 0
    
    def run(self):
        """Load balancer thread function"""
        self.running = True
        logger.info(f"Load Balancer {self.lb_id} started")
        
        while self.running:
            try:
                # Get packet from input queue with timeout
                job = self.input_queue.get(timeout=1.0)
                if job is None:  # Shutdown signal
                    break
                
                # Hash packet to select fast path
                fp_idx = hash(job) % self.fps_per_lb
                
                # Send to fast path queue
                try:
                    self.fp_queues[fp_idx].put(job, timeout=1.0)
                    self.packets_processed += 1
                except queue.Full:
                    logger.warning(f"LB{self.lb_id}: FP queue {fp_idx} full, dropping packet")
                
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"Load Balancer {self.lb_id} error: {e}")
        
        logger.info(f"Load Balancer {self.lb_id} stopped (processed {self.packets_processed} packets)")
    
    def stop(self):
        """Stop the load balancer"""
        self.running = False


class FastPathProcessor:
    """Fast path processor that classifies and filters packets"""
    
    def __init__(self, fp_id: int, input_queue: queue.Queue, output_queue: queue.Queue, 
                 engine: DPIEngine):
        self.fp_id = fp_id
        self.input_queue = input_queue
        self.output_queue = output_queue
        self.engine = engine
        self.running = False
        self.packets_processed = 0
        self.packets_passed = 0
        self.packets_blocked = 0
    
    def run(self):
        """Fast path processor thread function"""
        self.running = True
        logger.info(f"Fast Path {self.fp_id} started")
        
        while self.running:
            try:
                job = self.input_queue.get(timeout=1.0)
                if job is None:  # Shutdown signal
                    break
                
                # Process packet
                packet, packet_num = job
                result = self.engine.process_packet_inline(packet, packet_num)
                
                self.packets_processed += 1
                
                if result:  # Not blocked
                    self.packets_passed += 1
                    try:
                        self.output_queue.put((packet, packet_num), timeout=1.0)
                    except queue.Full:
                        logger.warning(f"FP{self.fp_id}: Output queue full, dropping packet {packet_num}")
                else:
                    self.packets_blocked += 1
                
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"Fast Path {self.fp_id} error: {e}")
        
        logger.info(f"Fast Path {self.fp_id} stopped (processed {self.packets_processed}, "
                   f"passed {self.packets_passed}, blocked {self.packets_blocked})")
    
    def stop(self):
        """Stop the processor"""
        self.running = False


class DPIEngineMultiThreaded(DPIEngine):
    """Multi-threaded DPI Engine"""
    
    def __init__(self, config: DPIEngine.Config = None):
        super().__init__(config)
        self.input_queue = queue.Queue(maxsize=config.queue_size if config else 10000)
        self.load_balancers = []
        self.fast_paths = []
        self.threads = []
    
    def process_file_mt(self, input_file: str, output_file: str) -> bool:
        """Process a PCAP file using multiple threads"""
        try:
            logger.info(f"Processing (multi-threaded): {input_file}")
            logger.info(f"Output to: {output_file}")
            
            # Initialize if not already done
            if self.rule_manager is None:
                if not self.initialize():
                    return False
            
            # Read input packets
            reader = PcapReader(input_file)
            if not reader.open():
                return False
            
            packets = []
            total_packets = 0
            
            while True:
                pkt = reader.read_next_packet()
                if pkt is None:
                    break
                total_packets += 1
                packets.append(pkt)
            
            logger.info(f"Read {total_packets} packets from input file")
            
            # Start threads
            self._start_processing_threads()
            
            # Feed packets to input queue
            for idx, packet in enumerate(packets, 1):
                try:
                    self.input_queue.put((packet, idx), timeout=2.0)
                except queue.Full:
                    logger.warning(f"Input queue full, skipping packet {idx}")
            
            # Send shutdown signals
            num_lbs = self.config.num_load_balancers
            for _ in range(num_lbs):
                try:
                    self.input_queue.put(None, timeout=1.0)
                except queue.Full:
                    pass
            
            # Wait for threads to complete
            for thread in self.threads:
                thread.join(timeout=30)
            
            # Collect output packets
            logger.info("Collecting output packets...")
            while not self.output_queue.empty():
                try:
                    packet, _ = self.output_queue.get_nowait()
                    self.output_packets.append(packet)
                except queue.Empty:
                    break
            
            logger.info(f"Collected {len(self.output_packets)} packets for output")
            
            # Write output
            writer = PcapWriter(output_file)
            writer.write_packets(self.output_packets)
            writer.close()
            
            # Print statistics
            if self.connection_table:
                stats = self.connection_table.get_global_stats()
                logger.info(f"\nFinal Statistics:")
                logger.info(f"  Total packets: {total_packets}")
                logger.info(f"  Output packets: {len(self.output_packets)}")
                logger.info(f"  Blocked packets: {total_packets - len(self.output_packets)}")
                logger.info(f"  {stats}")
            
            return True
        
        except Exception as e:
            logger.error(f"Error in multi-threaded processing: {e}")
            return False
    
    def _start_processing_threads(self):
        """Start all processing threads"""
        logger.info("Starting processing threads...")
        
        num_lbs = self.config.num_load_balancers
        fps_per_lb = self.config.fps_per_lb
        
        # Create load balancers
        for i in range(num_lbs):
            lb = LoadBalancer(i, fps_per_lb, self.input_queue, self.output_queue)
            self.load_balancers.append(lb)
            
            thread = threading.Thread(target=lb.run, name=f"LB-{i}", daemon=False)
            self.threads.append(thread)
            thread.start()
            
            # Create fast path processors for this LB
            for j in range(fps_per_lb):
                fp_id = i * fps_per_lb + j
                fp = FastPathProcessor(fp_id, lb.fp_queues[j], self.output_queue, self)
                self.fast_paths.append(fp)
                
                thread = threading.Thread(target=fp.run, name=f"FP-{fp_id}", daemon=False)
                self.threads.append(thread)
                thread.start()
        
        total_fps = num_lbs * fps_per_lb
        logger.info(f"Started {num_lbs} LBs and {total_fps} FPs")
    
    def process_packet_inline(self, packet, packet_num: int) -> bool:
        """
        Process a packet and return True if it should be passed, False if blocked
        This is called from fast path processors
        """
        try:
            # Parse packet
            parsed = PacketParser.parse(packet)
            if not parsed:
                return True  # No IP, just pass through
            
            # Get flow tuple
            five_tuple = parsed.get_five_tuple()
            if not five_tuple:
                return True  # Not an IP packet with TCP/UDP, just pass
            
            # Get or create connection (simplified)
            from connection_tracker import ConnectionTracker
            tracker = ConnectionTracker()
            conn = tracker.get_or_create_connection(five_tuple)
            
            # Extract application info from payload
            if parsed.has_tcp and parsed.payload_length > 0:
                from sni_extractor import SNIExtractor, HTTPHostExtractor
                
                # Try TLS SNI extraction
                if parsed.dest_port == 443 or parsed.src_port == 443:
                    sni = SNIExtractor.extract(parsed.payload_data)
                    if sni:
                        app = self._classify_app_from_sni(sni)
                        tracker.classify_connection(conn, app, sni)
                
                # Try HTTP Host extraction
                elif parsed.dest_port == 80 or parsed.src_port == 80:
                    host = HTTPHostExtractor.extract(parsed.payload_data)
                    if host:
                        tracker.classify_connection(conn, AppType.HTTP, host)
            
            # Check rules
            if self.rule_manager:
                should_block = self.rule_manager.should_block_packet(
                    five_tuple.src_ip,
                    five_tuple.dst_ip,
                    conn.app_type
                )
                return not should_block
            
            return True
        
        except Exception as e:
            logger.debug(f"Error processing packet {packet_num}: {e}")
            return True  # Pass through on error


def main():
    """Main entry point for multi-threaded version"""
    print("\n")
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║           DPI ENGINE (Multi-threaded) v1.0                    ║")
    print("║               Deep Packet Inspection System                   ║")
    print("╚══════════════════════════════════════════════════════════════╝\n")
    
    # Parse arguments
    parser = argparse.ArgumentParser(description="Multi-threaded DPI Engine")
    parser.add_argument("input_file", help="Input PCAP file")
    parser.add_argument("output_file", help="Output PCAP file")
    parser.add_argument("--rules", help="Rules file (JSON)")
    parser.add_argument("--lbs", type=int, default=2, help="Number of load balancers")
    parser.add_argument("--fps", type=int, default=2, help="FPs per load balancer")
    parser.add_argument("--verbose", action="store_true", help="Verbose logging")
    
    args = parser.parse_args()
    
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Create engine
    config = DPIEngine.Config()
    config.num_load_balancers = args.lbs
    config.fps_per_lb = args.fps
    config.rules_file = args.rules
    config.verbose = args.verbose
    
    engine = DPIEngineMultiThreaded(config)
    
    if not engine.initialize():
        logger.error("Failed to initialize engine")
        return 1
    
    # Process file
    start_time = time.time()
    
    if not engine.process_file_mt(args.input_file, args.output_file):
        logger.error("Failed to process file")
        return 1
    
    elapsed = time.time() - start_time
    logger.info(f"\nTotal processing time: {elapsed:.2f} seconds")
    
    return 0


if __name__ == "__main__":
    sys.exit(main())
