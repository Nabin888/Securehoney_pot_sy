#!/usr/bin/env python3
"""
Performance Tests for Honeypot System
"""

import pytest
import tempfile
import os
import sys
import time
import threading
from datetime import datetime

# Add project directories to path
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..'))
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..', 'server'))
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..', 'shared'))

from attack_logger import AttackLogger


@pytest.fixture
def performance_logger():
    """Fixture to provide a logger for performance testing."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        temp_file = f.name
    
    logger = AttackLogger(temp_file)
    logger.clear_logs()
    yield logger
    
    # Cleanup
    if os.path.exists(temp_file):
        os.remove(temp_file)


@pytest.mark.performance
class TestLoadTesting:
    """Load testing for the honeypot system."""
    
    def test_high_volume_logging_performance(self, performance_logger):
        """Test performance under high volume logging."""
        logger = performance_logger
        attack_count = 5000
        
        # Measure logging performance
        start_time = time.time()
        
        for i in range(attack_count):
            ip = f"10.0.{i // 256}.{i % 256}"
            username = f"attacker{i % 100}"
            password = f"guess{i % 1000}"
            status = "success" if i % 100 == 0 else "failed"
            
            logger.log_attack(ip, username, password, status)
        
        logging_time = time.time() - start_time
        
        # Measure save performance
        save_start = time.time()
        save_result = logger.save_to_file()
        save_time = time.time() - save_start
        
        # Measure load performance
        load_start = time.time()
        new_logger = AttackLogger(logger.log_file)
        load_time = time.time() - load_start
        
        # Performance assertions
        assert save_result is True
        assert logger.get_log_count() == attack_count
        assert new_logger.get_log_count() == attack_count
        
        # Performance benchmarks
        assert logging_time < 5.0    # Should complete in < 5 seconds
        assert save_time < 2.0        # Should complete save in < 2 seconds
        assert load_time < 2.0        # Should complete load in < 2 seconds
        
        print(f"Logging performance: {attack_count/logging_time:.0f} attacks/second")
        print(f"Save performance: {save_time:.3f} seconds")
        print(f"Load performance: {load_time:.3f} seconds")
    
    def test_concurrent_logging_performance(self, performance_logger):
        """Test concurrent logging performance."""
        logger = performance_logger
        thread_count = 20
        attacks_per_thread = 250
        total_attacks = thread_count * attacks_per_thread
        
        results = []
        errors = []
        
        def log_attacks_worker(thread_id):
            try:
                thread_start = time.time()
                for i in range(attacks_per_thread):
                    ip = f"192.168.{thread_id % 255}.{i % 255}"
                    username = f"user{thread_id}_{i}"
                    password = f"pass{thread_id}_{i}"
                    status = "failed"
                    
                    logger.log_attack(ip, username, password, status)
                
                thread_time = time.time() - thread_start
                results.append((thread_id, thread_time, attacks_per_thread))
                
            except Exception as e:
                errors.append((thread_id, e))
        
        # Start all threads
        start_time = time.time()
        threads = []
        
        for thread_id in range(thread_count):
            thread = threading.Thread(target=log_attacks_worker, args=(thread_id,))
            threads.append(thread)
            thread.start()
        
        # Wait for all threads to complete
        for thread in threads:
            thread.join(timeout=10)
        
        total_time = time.time() - start_time
        
        # Verify results
        assert len(errors) == 0, f"Errors occurred: {errors}"
        assert len(results) == thread_count
        assert logger.get_log_count() == total_attacks
        
        # Performance assertions
        assert total_time < 10.0  # Should complete in < 10 seconds
        
        # Calculate throughput
        total_logged_attacks = sum(count for _, _, count in results)
        throughput = total_logged_attacks / total_time
        
        print(f"Concurrent logging performance: {throughput:.0f} attacks/second")
        print(f"Total time: {total_time:.3f} seconds")
        print(f"Threads: {thread_count}")
        assert throughput > 500  # Should handle at least 500 attacks/second
    
    def test_memory_usage_under_load(self, performance_logger):
        """Test memory usage under high load."""
        import psutil
        import gc
        
        logger = performance_logger
        process = psutil.Process()
        
        # Get initial memory usage
        gc.collect()
        initial_memory = process.memory_info().rss / 1024 / 1024  # MB
        
        # Create large number of logs
        attack_count = 10000
        for i in range(attack_count):
            ip = f"172.16.{i // 256}.{i % 256}"
            username = f"user{i % 500}"
            password = f"password{i % 2000}"
            status = "success" if i % 200 == 0 else "failed"
            
            logger.log_attack(ip, username, password, status)
        
        # Get memory usage after logging
        gc.collect()
        after_logging_memory = process.memory_info().rss / 1024 / 1024  # MB
        
        # Save and reload
        logger.save_to_file()
        gc.collect()
        after_save_memory = process.memory_info().rss / 1024 / 1024  # MB
        
        # Load in new logger
        new_logger = AttackLogger(logger.log_file)
        gc.collect()
        after_load_memory = process.memory_info().rss / 1024 / 1024  # MB
        
        # Memory assertions
        memory_increase = after_logging_memory - initial_memory
        memory_per_log = memory_increase / attack_count * 1024  # KB per log
        
        print(f"Initial memory: {initial_memory:.1f} MB")
        print(f"After logging: {after_logging_memory:.1f} MB")
        print(f"After save: {after_save_memory:.1f} MB")
        print(f"After load: {after_load_memory:.1f} MB")
        print(f"Memory per log: {memory_per_log:.2f} KB")
        
        # Memory should be reasonable (less than 10 KB per log)
        assert memory_per_log < 10.0
        assert memory_increase < 100  # Total increase should be < 100 MB


@pytest.mark.performance
class TestResponseTimeTesting:
    """Response time testing for critical operations."""
    
    def test_log_creation_response_time(self, performance_logger):
        """Test log creation response time."""
        logger = performance_logger
        
        # Measure individual log creation times
        creation_times = []
        for i in range(1000):
            start_time = time.time()
            logger.log_attack(f"10.0.0.{i % 255}", "user", "pass", "failed")
            creation_time = time.time() - start_time
            creation_times.append(creation_time)
        
        # Calculate statistics
        avg_time = sum(creation_times) / len(creation_times)
        max_time = max(creation_times)
        p95_time = sorted(creation_times)[int(len(creation_times) * 0.95)]
        
        print(f"Average log creation time: {avg_time*1000:.3f} ms")
        print(f"Max log creation time: {max_time*1000:.3f} ms")
        print(f"95th percentile: {p95_time*1000:.3f} ms")
        
        # Response time assertions
        assert avg_time < 0.001    # Average < 1ms
        assert max_time < 0.01      # Max < 10ms
        assert p95_time < 0.002     # 95th percentile < 2ms
    
    def test_query_response_time(self, performance_logger):
        """Test query response time with large datasets."""
        logger = performance_logger
        
        # Create large dataset
        for i in range(5000):
            ip = f"192.168.{i // 256}.{i % 256}"
            logger.log_attack(ip, f"user{i}", "password", "failed")
        
        # Test get_logs() response time
        start_time = time.time()
        all_logs = logger.get_logs()
        get_logs_time = time.time() - start_time
        
        # Test get_logs_by_ip() response time
        start_time = time.time()
        ip_logs = logger.get_logs_by_ip("192.168.0.1")
        get_by_ip_time = time.time() - start_time
        
        # Test get_log_count() response time
        start_time = time.time()
        count = logger.get_log_count()
        get_count_time = time.time() - start_time
        
        print(f"get_logs() time: {get_logs_time*1000:.3f} ms ({len(all_logs)} logs)")
        print(f"get_logs_by_ip() time: {get_by_ip_time*1000:.3f} ms ({len(ip_logs)} logs)")
        print(f"get_log_count() time: {get_count_time*1000:.3f} ms ({count} total)")
        
        # Response time assertions
        assert get_logs_time < 0.1      # get_logs() < 100ms
        assert get_by_ip_time < 0.01    # get_logs_by_ip() < 10ms
        assert get_count_time < 0.001    # get_log_count() < 1ms
