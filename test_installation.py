"""
Quick test script to verify the Python DPI Engine installation
"""
import sys
import os
import logging

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def test_imports():
    """Test that all required modules can be imported"""
    logger.info("Testing imports...")
    
    try:
        import scapy
        logger.info("✓ Scapy imported successfully")
    except ImportError as e:
        logger.error(f"✗ Failed to import Scapy: {e}")
        logger.error("  Install with: pip install scapy")
        return False
    
    try:
        from dpi_types import AppType, FiveTuple, Connection
        logger.info("✓ dpi_types module imported")
    except ImportError as e:
        logger.error(f"✗ Failed to import types: {e}")
        return False
    
    try:
        from pcap_io import PcapReader, PcapWriter
        logger.info("✓ pcap_io module imported")
    except ImportError as e:
        logger.error(f"✗ Failed to import pcap_io: {e}")
        return False
    
    try:
        from packet_parser import PacketParser
        logger.info("✓ packet_parser module imported")
    except ImportError as e:
        logger.error(f"✗ Failed to import packet_parser: {e}")
        return False
    
    try:
        from sni_extractor import SNIExtractor, HTTPHostExtractor
        logger.info("✓ sni_extractor module imported")
    except ImportError as e:
        logger.error(f"✗ Failed to import sni_extractor: {e}")
        return False
    
    try:
        from connection_tracker import ConnectionTracker, GlobalConnectionTable
        logger.info("✓ connection_tracker module imported")
    except ImportError as e:
        logger.error(f"✗ Failed to import connection_tracker: {e}")
        return False
    
    try:
        from rule_manager import RuleManager
        logger.info("✓ rule_manager module imported")
    except ImportError as e:
        logger.error(f"✗ Failed to import rule_manager: {e}")
        return False
    
    try:
        from dpi_engine import DPIEngine
        logger.info("✓ dpi_engine module imported")
    except ImportError as e:
        logger.error(f"✗ Failed to import dpi_engine: {e}")
        return False
    
    return True


def test_data_structures():
    """Test core data structures"""
    logger.info("\nTesting data structures...")
    
    try:
        from dpi_types import FiveTuple, AppType, Connection, ConnectionState
        
        # Test FiveTuple
        tuple1 = FiveTuple("192.168.1.1", "8.8.8.8", 12345, 443, 6)
        logger.info(f"  Created FiveTuple: {tuple1}")
        
        # Test hash (for load balancing)
        h = hash(tuple1)
        logger.info(f"  FiveTuple hash: {h}")
        
        # Test reverse
        reverse = tuple1.reverse()
        logger.info(f"  Reversed: {reverse}")
        
        # Test Connection
        conn = Connection(five_tuple=tuple1)
        logger.info(f"  Created Connection: state={conn.state.name}, app={conn.app_type.name}")
        
        logger.info("✓ Data structures working")
        return True
    except Exception as e:
        logger.error(f"✗ Data structure test failed: {e}")
        return False


def test_sni_extraction():
    """Test SNI extraction"""
    logger.info("\nTesting SNI extraction...")
    
    try:
        from sni_extractor import SNIExtractor
        
        # This is a minimal TLS ClientHello (won't extract SNI but tests the function)
        test_payload = bytes([
            0x16,  # Content type: Handshake
            0x03, 0x03,  # Version: TLS 1.2
            0x00, 0x4A,  # Length
            0x01,  # Handshake type: ClientHello
            0x00, 0x00, 0x46,  # Handshake length
        ])
        
        # Just test that function doesn't crash
        result = SNIExtractor.is_tls_client_hello(test_payload)
        logger.info(f"  is_tls_client_hello test: {result}")
        
        logger.info("✓ SNI extraction module working")
        return True
    except Exception as e:
        logger.error(f"✗ SNI extraction test failed: {e}")
        return False


def test_rule_manager():
    """Test rule manager"""
    logger.info("\nTesting rule manager...")
    
    try:
        from rule_manager import RuleManager
        from dpi_types import AppType
        
        rm = RuleManager()
        
        # Test IP blocking
        rm.block_ip("192.168.1.1")
        assert rm.is_ip_blocked("192.168.1.1")
        logger.info("  IP blocking working")
        
        # Test app blocking
        rm.block_app(AppType.YOUTUBE)
        assert rm.is_app_blocked(AppType.YOUTUBE)
        logger.info("  App blocking working")
        
        # Test blocking decision
        blocked = rm.should_block_packet("192.168.1.1", "8.8.8.8", AppType.HTTP)
        assert blocked
        logger.info("  Blocking decision working")
        
        logger.info("✓ Rule manager working")
        return True
    except Exception as e:
        logger.error(f"✗ Rule manager test failed: {e}")
        return False


def main():
    """Run all tests"""
    print("\n" + "="*60)
    print("DPI Engine Python Installation Test")
    print("="*60 + "\n")
    
    tests = [
        ("Imports", test_imports),
        ("Data Structures", test_data_structures),
        ("SNI Extraction", test_sni_extraction),
        ("Rule Manager", test_rule_manager),
    ]
    
    passed = 0
    failed = 0
    
    for name, test_func in tests:
        try:
            if test_func():
                passed += 1
            else:
                failed += 1
        except Exception as e:
            logger.error(f"✗ {name} test crashed: {e}")
            failed += 1
    
    print("\n" + "="*60)
    print(f"Results: {passed} passed, {failed} failed")
    print("="*60 + "\n")
    
    if failed == 0:
        logger.info("✓ All tests passed! DPI Engine is ready to use.")
        print("\nNext steps:")
        print("1. Test with existing PCAP:")
        print("   python main.py test_dpi.pcap")
        print("\n2. Run DPI Engine:")
        print("   python dpi_main.py input.pcap output.pcap")
        print("\n3. Run multi-threaded version:")
        print("   python dpi_main_mt.py input.pcap output.pcap --lbs 2 --fps 2")
        return 0
    else:
        logger.error("✗ Some tests failed. Please check the errors above.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
