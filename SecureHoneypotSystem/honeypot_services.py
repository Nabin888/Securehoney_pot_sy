#!/usr/bin/env python3
"""
Honeypot Services Deployment Module.
Provides various honeypot service implementations for different protocols.
"""

import socket
import threading
import time
import json
import hashlib
import random
from datetime import datetime
from typing import Dict, List, Optional
import logging

from database.database_manager import DatabaseManager
from advanced_monitor import get_monitor


class HoneypotService:
    """Base class for honeypot services."""
    
    def __init__(self, port: int, service_name: str, db_manager: DatabaseManager):
        """
        Initialize honeypot service.
        
        Args:
            port: Port to listen on
            service_name: Name of the service
            db_manager: Database manager instance
        """
        self.port = port
        self.service_name = service_name
        self.db_manager = db_manager
        self.monitor = get_monitor(db_manager)
        self.is_running = False
        self.server_socket = None
        self.client_threads = []
        
        # Service statistics
        self.stats = {
            'total_connections': 0,
            'failed_logins': 0,
            'successful_logins': 0,
            'unique_ips': set(),
            'start_time': None
        }
        
        # Setup logging
        self.logger = logging.getLogger(f"honeypot_{service_name}")
        self.logger.setLevel(logging.INFO)
        
        # Common credentials to attract attackers
        self.common_usernames = [
            'admin', 'administrator', 'root', 'user', 'guest', 'test',
            'oracle', 'postgres', 'mysql', 'sa', 'tomcat', 'apache',
            'nginx', 'ftp', 'mail', 'web', 'demo', 'default'
        ]
        
        self.common_passwords = [
            'password', '123456', 'admin', 'root', 'toor', 'guest',
            'test', 'user', 'password123', 'admin123', 'qwerty',
            '12345678', 'abc123', 'letmein', 'monkey', 'dragon',
            'welcome', 'login', 'default', 'changeme', 'secret'
        ]
    
    def start_service(self):
        """Start the honeypot service."""
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind(('0.0.0.0', self.port))
            self.server_socket.listen(5)
            
            self.is_running = True
            self.stats['start_time'] = datetime.now()
            
            # Start service thread
            service_thread = threading.Thread(target=self._service_loop, daemon=True)
            service_thread.start()
            
            self.logger.info(f"{self.service_name} honeypot started on port {self.port}")
            self.db_manager.log_system_event(
                'service_started',
                f"{self.service_name} honeypot service started",
                {'port': self.port, 'service': self.service_name},
                'info'
            )
            
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to start {self.service_name} service: {e}")
            return False
    
    def stop_service(self):
        """Stop the honeypot service."""
        self.is_running = False
        
        if self.server_socket:
            self.server_socket.close()
        
        # Wait for client threads to finish
        for thread in self.client_threads:
            if thread.is_alive():
                thread.join(timeout=2)
        
        self.logger.info(f"{self.service_name} honeypot stopped")
        self.db_manager.log_system_event(
            'service_stopped',
            f"{self.service_name} honeypot service stopped",
            {'port': self.port, 'service': self.service_name},
            'info'
        )
    
    def _service_loop(self):
        """Main service loop for accepting connections."""
        while self.is_running:
            try:
                client_socket, client_address = self.server_socket.accept()
                self.stats['total_connections'] += 1
                self.stats['unique_ips'].add(client_address[0])
                
                # Handle client in separate thread
                client_thread = threading.Thread(
                    target=self._handle_client,
                    args=(client_socket, client_address),
                    daemon=True
                )
                client_thread.start()
                self.client_threads.append(client_thread)
                
                # Clean up finished threads
                self.client_threads = [t for t in self.client_threads if t.is_alive()]
                
            except Exception as e:
                if self.is_running:
                    self.logger.error(f"Error in {self.service_name} service loop: {e}")
                time.sleep(1)
    
    def _handle_client(self, client_socket: socket.socket, client_address: tuple):
        """
        Handle client connection.
        
        Args:
            client_socket: Client socket
            client_address: Client address (ip, port)
        """
        try:
            ip_address, port = client_address
            
            # Log connection
            self.logger.info(f"New connection to {self.service_name} from {ip_address}:{port}")
            
            # Check if IP is blocked
            is_blocked, block_info = self.db_manager.is_ip_blocked(ip_address)
            if is_blocked:
                self.logger.warning(f"Blocked IP {ip_address} attempted connection to {self.service_name}")
                client_socket.close()
                return
            
            # Handle the connection (implemented by subclasses)
            self._process_connection(client_socket, client_address)
            
        except Exception as e:
            self.logger.error(f"Error handling client {client_address}: {e}")
        finally:
            try:
                client_socket.close()
            except:
                pass
    
    def _process_connection(self, client_socket: socket.socket, client_address: tuple):
        """Process the connection (to be implemented by subclasses)."""
        raise NotImplementedError("Subclasses must implement _process_connection")
    
    def _log_attack(self, ip_address: str, username: str, password: str, status: str = "failed"):
        """Log an attack attempt."""
        self.monitor.log_attack(
            ip_address, username, password, status,
            attack_type=self.service_name.lower(),
            user_agent=f"{self.service_name} Honeypot"
        )
        
        if status == "failed":
            self.stats['failed_logins'] += 1
        else:
            self.stats['successful_logins'] += 1
    
    def get_stats(self) -> Dict:
        """Get service statistics."""
        return {
            'service': self.service_name,
            'port': self.port,
            'is_running': self.is_running,
            'total_connections': self.stats['total_connections'],
            'failed_logins': self.stats['failed_logins'],
            'successful_logins': self.stats['successful_logins'],
            'unique_ips': len(self.stats['unique_ips']),
            'uptime': str(datetime.now() - self.stats['start_time']) if self.stats['start_time'] else 'N/A'
        }


class SSHHoneypot(HoneypotService):
    """SSH honeypot service."""
    
    def __init__(self, port: int = 22, db_manager: DatabaseManager = None):
        super().__init__(port, "SSH", db_manager)
        
        # SSH banner
        self.ssh_banner = "SSH-2.0-OpenSSH_7.4p1 Ubuntu-16.04.7"
        
        # Authentication prompts
        self.auth_prompts = {
            'username': "login as: ",
            'password': "Password: "
        }
        
        # Failure messages
        self.failure_messages = [
            "Permission denied, please try again.",
            "Authentication failed.",
            "Invalid password.",
            "Access denied.",
            "Login incorrect."
        ]
    
    def _process_connection(self, client_socket: socket.socket, client_address: tuple):
        """Process SSH connection."""
        try:
            ip_address = client_address[0]
            
            # Send SSH banner
            client_socket.send(f"{self.ssh_banner}\r\n".encode())
            
            # Get username
            client_socket.send(self.auth_prompts['username'].encode())
            username = client_socket.recv(1024).decode().strip()
            
            if not username:
                return
            
            # Get password
            client_socket.send(self.auth_prompts['password'].encode())
            password = client_socket.recv(1024).decode().strip()
            
            if not password:
                return
            
            # Log the attack
            self._log_attack(ip_address, username, password, "failed")
            
            # Send failure message
            failure_msg = random.choice(self.failure_messages)
            client_socket.send(f"{failure_msg}\r\n".encode())
            
            # Allow multiple attempts
            for _ in range(2):
                client_socket.send(self.auth_prompts['password'].encode())
                password = client_socket.recv(1024).decode().strip()
                if password:
                    self._log_attack(ip_address, username, password, "failed")
                    failure_msg = random.choice(self.failure_messages)
                    client_socket.send(f"{failure_msg}\r\n".encode())
            
        except Exception as e:
            self.logger.error(f"Error in SSH honeypot: {e}")


class FTPHoneypot(HoneypotService):
    """FTP honeypot service."""
    
    def __init__(self, port: int = 21, db_manager: DatabaseManager = None):
        super().__init__(port, "FTP", db_manager)
        
        # FTP banner
        self.ftp_banner = "220 ProFTPD 1.3.5a Server ready"
    
    def _process_connection(self, client_socket: socket.socket, client_address: tuple):
        """Process FTP connection."""
        try:
            ip_address = client_address[0]
            
            # Send FTP banner
            client_socket.send(f"{self.ftp_banner}\r\n".encode())
            
            username = None
            
            while True:
                # Receive command
                data = client_socket.recv(1024).decode().strip()
                if not data:
                    break
                
                command = data.split()[0].upper()
                
                if command == "USER":
                    username = data.split()[1] if len(data.split()) > 1 else ""
                    client_socket.send(b"331 Password required\r\n")
                
                elif command == "PASS":
                    password = data.split()[1] if len(data.split()) > 1 else ""
                    
                    if username:
                        self._log_attack(ip_address, username, password, "failed")
                    
                    client_socket.send(b"530 Login incorrect\r\n")
                
                elif command == "QUIT":
                    client_socket.send(b"221 Goodbye\r\n")
                    break
                
                else:
                    client_socket.send(b"530 Not logged in\r\n")
            
        except Exception as e:
            self.logger.error(f"Error in FTP honeypot: {e}")


class HTTPHoneypot(HoneypotService):
    """HTTP honeypot service."""
    
    def __init__(self, port: int = 80, db_manager: DatabaseManager = None):
        super().__init__(port, "HTTP", db_manager)
        
        # Fake HTTP responses
        self.responses = {
            'login_page': '''HTTP/1.1 200 OK
Content-Type: text/html

<!DOCTYPE html>
<html>
<head><title>Login</title></head>
<body>
<h1>Admin Login</h1>
<form method="post">
Username: <input type="text" name="username"><br>
Password: <input type="password" name="password"><br>
<input type="submit" value="Login">
</form>
</body>
</html>''',
            
            'login_failed': '''HTTP/1.1 200 OK
Content-Type: text/html

<!DOCTYPE html>
<html>
<head><title>Login Failed</title></head>
<body>
<h1>Login Failed</h1>
<p>Invalid username or password. Please try again.</p>
<a href="/">Back to login</a>
</body>
</html>''',
            
            'admin_panel': '''HTTP/1.1 200 OK
Content-Type: text/html

<!DOCTYPE html>
<html>
<head><title>Admin Panel</title></head>
<body>
<h1>Welcome to Admin Panel</h1>
<p>System management interface</p>
</body>
</html>'''
        }
    
    def _process_connection(self, client_socket: socket.socket, client_address: tuple):
        """Process HTTP connection."""
        try:
            ip_address = client_address[0]
            
            # Receive HTTP request
            request = client_socket.recv(1024).decode()
            
            if not request:
                return
            
            # Parse request
            lines = request.split('\n')
            if not lines:
                return
            
            request_line = lines[0].strip()
            
            if 'GET' in request_line and '/' in request_line:
                # Send login page
                client_socket.send(self.responses['login_page'].encode())
            
            elif 'POST' in request_line and 'username=' in request:
                # Extract credentials
                username = password = ""
                
                for line in lines:
                    if 'username=' in line:
                        parts = line.split('&')
                        for part in parts:
                            if 'username=' in part:
                                username = part.split('=')[1].strip()
                            elif 'password=' in part:
                                password = part.split('=')[1].strip()
                
                if username and password:
                    self._log_attack(ip_address, username, password, "failed")
                
                # Send failed login page
                client_socket.send(self.responses['login_failed'].encode())
            
            else:
                # Default response
                client_socket.send(self.responses['login_page'].encode())
            
        except Exception as e:
            self.logger.error(f"Error in HTTP honeypot: {e}")


class TelnetHoneypot(HoneypotService):
    """Telnet honeypot service."""
    
    def __init__(self, port: int = 23, db_manager: DatabaseManager = None):
        super().__init__(port, "Telnet", db_manager)
        
        # Telnet banner
        self.telnet_banner = "Ubuntu 16.04.7 LTS\\n\\nLogin: "
    
    def _process_connection(self, client_socket: socket.socket, client_address: tuple):
        """Process Telnet connection."""
        try:
            ip_address = client_address[0]
            
            # Send telnet banner
            client_socket.send(self.telnet_banner.encode())
            
            # Get username
            username = client_socket.recv(1024).decode().strip()
            if not username:
                return
            
            # Get password
            client_socket.send(b"Password: ")
            password = client_socket.recv(1024).decode().strip()
            if not password:
                return
            
            # Log the attack
            self._log_attack(ip_address, username, password, "failed")
            
            # Send failure message
            client_socket.send(b"Login incorrect\\n\\nLogin: ")
            
            # Allow one more attempt
            username2 = client_socket.recv(1024).decode().strip()
            if username2:
                client_socket.send(b"Password: ")
                password2 = client_socket.recv(1024).decode().strip()
                if password2:
                    self._log_attack(ip_address, username2, password2, "failed")
            
            client_socket.send(b"Login incorrect\\nConnection closed.\\n")
            
        except Exception as e:
            self.logger.error(f"Error in Telnet honeypot: {e}")


class MySQLHoneypot(HoneypotService):
    """MySQL honeypot service."""
    
    def __init__(self, port: int = 3306, db_manager: DatabaseManager = None):
        super().__init__(port, "MySQL", db_manager)
        
        # MySQL handshake packet (simplified)
        self.mysql_handshake = (
            b"\\x5a\\x00\\x00\\x00\\x0a"  # Protocol version
            b"8.0.23\\x00"              # Server version
            b"\\x01\\x00\\x00\\x00"      # Connection ID
            b"\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00"  # Auth data
            b"\\x00"                     # Capabilities
            b"\\x00"                     # Character set
            b"\\x00\\x00"                # Status
            b"\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00"  # Extended capabilities
        )
    
    def _process_connection(self, client_socket: socket.socket, client_address: tuple):
        """Process MySQL connection."""
        try:
            ip_address = client_address[0]
            
            # Send MySQL handshake
            client_socket.send(self.mysql_handshake)
            
            # Receive authentication packet
            auth_packet = client_socket.recv(1024)
            
            if len(auth_packet) < 20:
                return
            
            # Parse authentication packet (simplified)
            # In a real implementation, this would parse the MySQL protocol
            # For demo purposes, we'll extract username/password from packet
            
            # Log connection attempt
            self._log_attack(ip_address, "mysql_user", "mysql_pass", "failed")
            
            # Send error packet
            error_packet = (
                b"\\xff\\x48\\x04\\x23\\x48\\x6f\\x73\\x74\\x20\\x27\\x75\\x73\\x65\\x72\\x27\\x20\\x69\\x73\\x20\\x6e\\x6f\\x74\\x20\\x61\\x6c\\x6c\\x6f\\x77\\x65\\x64\\x20\\x74\\x6f\\x20\\x63\\x6f\\x6e\\x6e\\x65\\x63\\x74"
            )
            client_socket.send(error_packet)
            
        except Exception as e:
            self.logger.error(f"Error in MySQL honeypot: {e}")


class HoneypotManager:
    """Manages multiple honeypot services."""
    
    def __init__(self, db_manager: DatabaseManager):
        """
        Initialize honeypot manager.
        
        Args:
            db_manager: Database manager instance
        """
        self.db_manager = db_manager
        self.services = {}
        self.is_running = False
        
        # Setup logging
        self.logger = logging.getLogger("honeypot_manager")
        self.logger.setLevel(logging.INFO)
    
    def add_service(self, service: HoneypotService):
        """Add a honeypot service."""
        self.services[service.service_name] = service
        self.logger.info(f"Added {service.service_name} service on port {service.port}")
    
    def start_all_services(self):
        """Start all honeypot services."""
        success_count = 0
        
        for service_name, service in self.services.items():
            if service.start_service():
                success_count += 1
            else:
                self.logger.error(f"Failed to start {service_name} service")
        
        if success_count > 0:
            self.is_running = True
            self.logger.info(f"Started {success_count}/{len(self.services)} honeypot services")
            self.db_manager.log_system_event(
                'services_started',
                f"Started {success_count} honeypot services",
                {'services': list(self.services.keys())},
                'info'
            )
        
        return success_count
    
    def stop_all_services(self):
        """Stop all honeypot services."""
        for service_name, service in self.services.items():
            service.stop_service()
        
        self.is_running = False
        self.logger.info("Stopped all honeypot services")
        self.db_manager.log_system_event(
            'services_stopped',
            "Stopped all honeypot services",
            {'services': list(self.services.keys())},
            'info'
        )
    
    def get_service_stats(self) -> List[Dict]:
        """Get statistics for all services."""
        return [service.get_stats() for service in self.services.values()]
    
    def get_total_stats(self) -> Dict:
        """Get total statistics across all services."""
        total_stats = {
            'total_services': len(self.services),
            'running_services': sum(1 for s in self.services.values() if s.is_running),
            'total_connections': sum(s.stats['total_connections'] for s in self.services.values()),
            'total_failed_logins': sum(s.stats['failed_logins'] for s in self.services.values()),
            'total_successful_logins': sum(s.stats['successful_logins'] for s in self.services.values()),
            'unique_ips': len(set().union(*[s.stats['unique_ips'] for s in self.services.values()])),
            'services': {}
        }
        
        for service_name, service in self.services.items():
            total_stats['services'][service_name] = service.get_stats()
        
        return total_stats


def create_default_honeypot_manager(db_manager: DatabaseManager) -> HoneypotManager:
    """Create a honeypot manager with default services."""
    manager = HoneypotManager(db_manager)
    
    # Add default honeypot services
    services = [
        SSHHoneypot(2222, db_manager),    # SSH on non-standard port
        FTPHoneypot(2121, db_manager),    # FTP on non-standard port
        HTTPHoneypot(8080, db_manager),    # HTTP on non-standard port
        TelnetHoneypot(2323, db_manager),  # Telnet on non-standard port
        MySQLHoneypot(3307, db_manager)    # MySQL on non-standard port
    ]
    
    for service in services:
        manager.add_service(service)
    
    return manager


def main():
    """Main function to test honeypot services."""
    import logging
    
    # Setup logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    # Initialize database
    db_manager = DatabaseManager()
    
    # Create honeypot manager
    manager = create_default_honeypot_manager(db_manager)
    
    print("🚀 Starting Honeypot Services...")
    print("=" * 50)
    
    # Start services
    started = manager.start_all_services()
    
    if started > 0:
        print(f"✅ Started {started} honeypot services")
        print("\n📊 Active Services:")
        for service_name, service in manager.services.items():
            status = "🟢 Running" if service.is_running else "🔴 Stopped"
            print(f"   {service_name}: Port {service.port} - {status}")
        
        print("\n🔍 Services are now listening for connections...")
        print("Try connecting to any of the services to test the honeypot!")
        print("Example: telnet localhost 2323 (Telnet)")
        print("Example: ssh admin@localhost -p 2222 (SSH)")
        
        try:
            # Keep running
            while True:
                time.sleep(10)
                
                # Print statistics
                stats = manager.get_total_stats()
                print(f"\r📈 Connections: {stats['total_connections']} | "
                      f"Failed Logins: {stats['total_failed_logins']} | "
                      f"Unique IPs: {stats['unique_ips']}", end="")
                
        except KeyboardInterrupt:
            print("\n\n⏹️  Stopping honeypot services...")
            manager.stop_all_services()
            print("✅ All services stopped")
    
    else:
        print("❌ Failed to start any honeypot services")


if __name__ == "__main__":
    main()
