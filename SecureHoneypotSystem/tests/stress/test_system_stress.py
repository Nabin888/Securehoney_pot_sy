#!/usr/bin/env python3
"""
Stress Tests for Honeypot System
"""

import pytest
import tempfile
import os
import sys
import time
import threading
import random
from datetime import datetime

# Add project directories to path
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..'))
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..', 'server'))
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..', 'shared'))

from attack_logger import AttackLogger


@pytest.fixture
def stress_logger():
    """Fixture to provide a logger for stress testing."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        temp_file = f.name
    
    logger = AttackLogger(temp_file)
    logger.clear_logs()
    yield logger
    
    # Cleanup
    if os.path.exists(temp_file):
        os.remove(temp_file)


@pytest.mark.stress
class TestSystemStress:
    """Stress testing for the honeypot system."""
    
    def test_extreme_load_stress(self, stress_logger):
        """Test system under extreme load."""
        logger = stress_logger
        attack_count = 50000  # 50k attacks
        
        print(f"Starting extreme load test with {attack_count} attacks...")
        start_time = time.time()
        
        # Generate extreme load
        for i in range(attack_count):
            ip = f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"
            username = f"attacker{i % 1000}"
            password = f"guess{i % 10000}"
            status = "success" if i % 1000 == 0 else "failed"
            
            logger.log_attack(ip, username, password, status)
            
            # Progress indicator
            if i % 10000 == 0:
                print(f"Processed {i}/{attack_count} attacks...")
        
        creation_time = time.time() - start_time
        print(f"Attack creation completed in {creation_time:.2f} seconds")
        
        # Test save performance under stress
        save_start = time.time()
        save_result = logger.save_to_file()
        save_time = time.time() - save_start
        
        # Verify integrity
        assert save_result is True
        assert logger.get_log_count() == attack_count
        
        # Performance assertions
        throughput = attack_count / creation_time
        print(f"Extreme load throughput: {throughput:.0f} attacks/second")
        print(f"Save time under stress: {save_time:.3f} seconds")
        
        # Should handle extreme load
        assert throughput > 1000  # At least 1000 attacks/second
        assert save_time < 10.0     # Save should complete in < 10 seconds
    
    def test_concurrent_stress_threads(self, stress_logger):
        """Test system with many concurrent threads."""
        logger = stress_logger
        thread_count = 100
        attacks_per_thread = 500
        total_attacks = thread_count * attacks_per_thread
        
        print(f"Starting concurrent stress test: {thread_count} threads, {attacks_per_thread} attacks each")
        
        results = []
        errors = []
        
        def stress_worker(worker_id):
            try:
                worker_start = time.time()
                for i in range(attacks_per_thread):
                    # Generate random attack data
                    ip = f"{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"
                    username = f"user{worker_id}_{i}"
                    password = f"pass{random.randint(1,10000)}"
                    status = random.choice(["failed", "failed", "failed", "success"])  # 25% success rate
                    
                    logger.log_attack(ip, username, password, status)
                
                worker_time = time.time() - worker_start
                results.append((worker_id, worker_time, attacks_per_thread))
                
            except Exception as e:
                errors.append((worker_id, e))
        
        # Start all threads simultaneously
        start_time = time.time()
        threads = []
        
        for worker_id in range(thread_count):
            thread = threading.Thread(target=stress_worker, args=(worker_id,))
            threads.append(thread)
            thread.start()
        
        # Wait for all threads
        for thread in threads:
            thread.join(timeout=30)
        
        total_time = time.time() - start_time
        
        # Verify results
        assert len(errors) == 0, f"Errors in stress test: {errors}"
        assert len(results) == thread_count
        assert logger.get_log_count() == total_attacks
        
        # Calculate performance metrics
        total_throughput = total_attacks / total_time
        avg_thread_time = sum(time_taken for _, time_taken, _ in results) / len(results)
        
        print(f"Concurrent stress throughput: {total_throughput:.0f} attacks/second")
        print(f"Total time: {total_time:.2f} seconds")
        print(f"Average thread time: {avg_thread_time:.2f} seconds")
        
        # Stress assertions
        assert total_time < 60.0      # Should complete in < 1 minute
        assert total_throughput > 500  # At least 500 attacks/second under stress
    
    def test_memory_stress(self, stress_logger):
        """Test memory usage under stress conditions."""
        import psutil
        import gc
        
        logger = stress_logger
        process = psutil.Process()
        
        print("Starting memory stress test...")
        
        # Get initial memory
        gc.collect()
        initial_memory = process.memory_info().rss / 1024 / 1024  # MB
        
        # Create memory stress with many logs
        stress_count = 100000
        for i in range(stress_count):
            # Create logs with large data to stress memory
            ip = f"{i % 255}.{(i//255) % 255}.{(i//65025) % 255}.{(i//16581375) % 255}"
            username = f"user_{i}_with_long_name_to_increase_memory_usage"
            password = f"password_{i}_with_very_long_string_to_test_memory_efficiency_under_stress_conditions"
            status = "success" if i % 1000 == 0 else "failed"
            
            logger.log_attack(ip, username, password, status)
            
            # Progress and memory check
            if i % 20000 == 0:
                current_memory = process.memory_info().rss / 1024 / 1024
                print(f"Processed {i}/{stress_count} attacks, Memory: {current_memory:.1f} MB")
        
        # Memory after stress
        gc.collect()
        stress_memory = process.memory_info().rss / 1024 / 1024  # MB
        
        # Save under stress
        save_start = time.time()
        logger.save_to_file()
        save_time = time.time() - save_start
        
        # Memory after save
        gc.collect()
        after_save_memory = process.memory_info().rss / 1024 / 1024  # MB
        
        # Calculate memory metrics
        memory_increase = stress_memory - initial_memory
        memory_per_log = memory_increase / stress_count  # MB per log
        
        print(f"Memory stress test results:")
        print(f"  Initial memory: {initial_memory:.1f} MB")
        print(f"  After stress: {stress_memory:.1f} MB")
        print(f"  Memory increase: {memory_increase:.1f} MB")
        print(f"  Memory per log: {memory_per_log*1024:.2f} KB")
        print(f"  Save time: {save_time:.3f} seconds")
        
        # Memory stress assertions
        assert memory_per_log < 0.05    # Less than 50 KB per log
        assert memory_increase < 500      # Total increase < 500 MB
        assert save_time < 20.0         # Save should complete in < 20 seconds
    
    def test_file_io_stress(self, stress_logger):
        """Test file I/O under stress conditions."""
        logger = stress_logger
        
        print("Starting file I/O stress test...")
        
        # Create initial dataset
        initial_count = 10000
        for i in range(initial_count):
            logger.log_attack(f"10.0.{i % 255}.{i % 255}", f"user{i}", "password", "failed")
        
        # Stress test with repeated save/load cycles
        cycles = 50
        save_times = []
        load_times = []
        
        for cycle in range(cycles):
            # Add more logs each cycle
            for i in range(100):
                logger.log_attack(f"192.168.{cycle % 255}.{i % 255}", f"cycle{cycle}_user{i}", "password", "failed")
            
            # Measure save time
            save_start = time.time()
            save_result = logger.save_to_file()
            save_time = time.time() - save_start
            save_times.append(save_time)
            
            # Measure load time
            load_start = time.time()
            new_logger = AttackLogger(logger.log_file)
            load_time = time.time() - load_start
            load_times.append(load_time)
            
            assert save_result is True
            
            if cycle % 10 == 0:
                print(f"Completed {cycle}/{cycles} cycles, Logs: {new_logger.get_log_count()}")
        
        # Calculate I/O performance metrics
        avg_save_time = sum(save_times) / len(save_times)
        avg_load_time = sum(load_times) / len(load_times)
        max_save_time = max(save_times)
        max_load_time = max(load_times)
        
        final_log_count = logger.get_log_count()
        
        print(f"File I/O stress test results:")
        print(f"  Total cycles: {cycles}")
        print(f"  Final log count: {final_log_count}")
        print(f"  Average save time: {avg_save_time*1000:.2f} ms")
        print(f"  Average load time: {avg_load_time*1000:.2f} ms")
        print(f"  Max save time: {max_save_time*1000:.2f} ms")
        print(f"  Max load time: {max_load_time*1000:.2f} ms")
        
        # I/O stress assertions
        assert avg_save_time < 0.1    # Average save < 100ms
        assert avg_load_time < 0.05    # Average load < 50ms
        assert max_save_time < 1.0     # Max save < 1 second
        assert max_load_time < 0.5     # Max load < 500ms
        assert final_log_count == initial_count + (cycles * 100)
