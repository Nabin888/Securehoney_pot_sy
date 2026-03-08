#!/usr/bin/env python3
"""
Integration Tests for Honeypot System
"""

import pytest
import tempfile
import os
import sys
import time
from datetime import datetime

# Add project directories to path
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..'))
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..', 'server'))
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..', 'shared'))

from attack_logger import AttackLogger
from shared.attack_log import AttackLog


@pytest.fixture
def isolated_logger():
    """Fixture to provide a completely isolated AttackLogger instance."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        temp_file = f.name
    
    logger = AttackLogger(temp_file)
    logger.clear_logs()  # Start with empty logs
    yield logger
    
    # Cleanup
    if os.path.exists(temp_file):
        os.remove(temp_file)


@pytest.mark.integration
class TestHoneypotIntegration:
    """Integration tests for the complete honeypot system."""
    
    def test_attack_logging_to_database_flow(self, isolated_logger):
        """Test complete attack logging flow."""
        logger = isolated_logger
        
        # Simulate multiple attacks
        attacks = [
            ("192.168.1.100", "admin", "password1", "failed"),
            ("192.168.1.100", "root", "password2", "failed"),
            ("192.168.1.101", "user", "password3", "success"),
            ("10.0.0.50", "administrator", "password4", "failed"),
        ]
        
        # Log attacks
        logged_attacks = []
        for ip, username, password, status in attacks:
            log = logger.log_attack(ip, username, password, status)
            logged_attacks.append(log)
            time.sleep(0.01)  # Small delay to ensure different timestamps
        
        # Verify all attacks were logged
        assert len(logged_attacks) == len(attacks)
        assert logger.get_log_count() == len(attacks)
        
        # Verify persistence
        save_result = logger.save_to_file()
        assert save_result is True
        
        # Verify retrieval
        all_logs = logger.get_logs()
        assert len(all_logs) >= len(attacks)
        
        # Verify IP filtering works
        ip_100_logs = logger.get_logs_by_ip("192.168.1.100")
        assert len(ip_100_logs) == 2
        
        ip_101_logs = logger.get_logs_by_ip("192.168.1.101")
        assert len(ip_101_logs) == 1
    
    def test_concurrent_attack_logging(self, isolated_logger):
        """Test concurrent attack logging."""
        import threading
        
        logger = isolated_logger
        results = []
        errors = []
        
        def log_attack_worker(ip, username, password, status):
            try:
                log = logger.log_attack(ip, username, password, status)
                results.append(log)
            except Exception as e:
                errors.append(e)
        
        # Create multiple threads to simulate concurrent attacks
        threads = []
        for i in range(10):
            thread = threading.Thread(
                target=log_attack_worker,
                args=(f"192.168.1.{100+i}", f"user{i}", f"pass{i}", "failed")
            )
            threads.append(thread)
        
        # Start all threads
        for thread in threads:
            thread.start()
        
        # Wait for all threads to complete
        for thread in threads:
            thread.join(timeout=5)
        
        # Verify results
        assert len(errors) == 0, f"Errors occurred: {errors}"
        assert len(results) == 10
        assert logger.get_log_count() == 10
    
    def test_attack_data_integrity(self, isolated_logger):
        """Test attack data integrity over multiple operations."""
        logger = isolated_logger
        
        # Add attacks with different characteristics
        original_logs = []
        for i in range(50):
            ip = f"192.168.1.{100 + (i % 10)}"
            username = f"user{i % 5}"
            password = f"password{i}"
            status = "success" if i % 10 == 0 else "failed"
            
            log = logger.log_attack(ip, username, password, status)
            original_logs.append(log)
        
        # Save and reload
        logger.save_to_file()
        new_logger = AttackLogger(logger.log_file)
        reloaded_logs = new_logger.get_logs()
        
        # Verify data integrity
        assert len(reloaded_logs) >= len(original_logs)
        
        # Check specific log integrity
        for original_log in original_logs:
            matching_logs = [
                log for log in reloaded_logs
                if (log.ip_address == original_log.ip_address and
                    log.username == original_log.username and
                    log.password == original_log.password and
                    log.status == original_log.status)
            ]
            assert len(matching_logs) > 0
    
    def test_high_volume_attack_simulation(self, isolated_logger):
        """Test system behavior under high attack volume."""
        logger = isolated_logger
        
        # Simulate high volume attacks (1000 attacks)
        attack_count = 1000
        for i in range(attack_count):
            ip = f"192.168.1.{100 + (i % 50)}"
            username = f"attacker{i % 20}"
            password = f"guess{i % 100}"
            status = "success" if i % 50 == 0 else "failed"
            
            logger.log_attack(ip, username, password, status)
            
            # Periodic save to test performance
            if i % 100 == 0:
                logger.save_to_file()
        
        # Final save
        logger.save_to_file()
        
        # Verify all attacks were processed
        assert logger.get_log_count() == attack_count
        
        # Verify system can handle the load
        all_logs = logger.get_logs()
        assert len(all_logs) == attack_count
        
        # Verify IP distribution
        unique_ips = set(log.ip_address for log in all_logs)
        assert len(unique_ips) == 50  # Should have 50 unique IPs
        
        # Verify success rate
        successful_attacks = [log for log in all_logs if log.status == "success"]
        expected_success = attack_count // 50  # 1 success per 50 attacks
        assert len(successful_attacks) == expected_success


@pytest.mark.integration
@pytest.mark.slow
class TestSystemPerformance:
    """Performance tests for the honeypot system."""
    
    def test_large_dataset_handling(self, isolated_logger):
        """Test handling of large datasets."""
        logger = isolated_logger
        
        # Create a large dataset (10,000 logs)
        large_dataset_size = 10000
        start_time = time.time()
        
        for i in range(large_dataset_size):
            ip = f"10.0.{i // 256}.{i % 256}"
            username = f"user{i % 1000}"
            password = f"pass{i % 5000}"
            status = "success" if i % 100 == 0 else "failed"
            
            logger.log_attack(ip, username, password, status)
        
        creation_time = time.time() - start_time
        
        # Test save performance
        save_start = time.time()
        logger.save_to_file()
        save_time = time.time() - save_start
        
        # Test load performance
        load_start = time.time()
        new_logger = AttackLogger(logger.log_file)
        load_time = time.time() - load_start
        
        # Performance assertions
        assert logger.get_log_count() == large_dataset_size
        assert creation_time < 10.0  # Should complete creation in < 10 seconds
        assert save_time < 5.0     # Should complete save in < 5 seconds
        assert load_time < 5.0     # Should complete load in < 5 seconds
        
        # Verify data integrity
        loaded_logs = new_logger.get_logs()
        assert len(loaded_logs) == large_dataset_size
