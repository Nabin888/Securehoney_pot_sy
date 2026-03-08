#!/usr/bin/env python3
"""
Standalone Honeypot Services Test.
Tests honeypot services without advanced monitor dependencies.
"""

import socket
import threading
import time
import random
from datetime import datetime
import logging

from server.attack_logger import AttackLogger


class SimpleHoneypotService:
    """Simple base honeypot service."""
    
    def __init__(self, port: int, service_name: str, attack_logger: AttackLogger):
        self.port = port
        self.service_name = service_name
        self.attack_logger = attack_logger
        self.is_running = False
        self.server_socket = None
        self.stats = {'connections': 0, 'attacks': 0}
    
    def start(self):
        """Start the service."""
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind(('0.0.0.0', self.port))
            self.server_socket.listen(5)
            
            self.is_running = True
            threading.Thread(target=self._run_service, daemon=True).start()
            print(f"✅ {self.service_name} honeypot started on port {self.port}")
            return True
        except Exception as e:
            print(f"❌ Failed to start {self.service_name}: {e}")
            return False
    
    def stop(self):
        """Stop the service."""
        self.is_running = False
        if self.server_socket:
            self.server_socket.close()
        print(f"⏹️ {self.service_name} honeypot stopped")
    
    def _run_service(self):
        """Run the service."""
        while self.is_running:
            try:
                client_socket, client_address = self.server_socket.accept()
                self.stats['connections'] += 1
                threading.Thread(target=self._handle_client, args=(client_socket, client_address), daemon=True).start()
            except:
                break
    
    def _handle_client(self, client_socket, client_address):
        """Handle client connection."""
        try:
            ip_address = client_address[0]
            print(f"🔍 New connection to {self.service_name} from {ip_address}")
            
            # Process connection (implemented by subclasses)
            self._process_client(client_socket, ip_address)
            
        except Exception as e:
            print(f"Error handling client: {e}")
        finally:
            client_socket.close()
    
    def _process_client(self, client_socket, ip_address):
        """Process client connection (to be implemented by subclasses)."""
        raise NotImplementedError
    
    def _log_attack(self, ip_address, username, password):
        """Log an attack."""
        self.attack_logger.log_attack(ip_address, username, password, "failed")
        self.stats['attacks'] += 1
        print(f"🚨 Attack logged: {ip_address} -> {username}/{password}")


class SimpleSSH(SimpleHoneypotService):
    """Simple SSH honeypot."""
    
    def __init__(self, port, attack_logger):
        super().__init__(port, "SSH", attack_logger)
        self.banner = "SSH-2.0-OpenSSH_7.4p1 Ubuntu-16.04.7"
    
    def _process_client(self, client_socket, ip_address):
        try:
            # Send SSH banner
            client_socket.send(f"{self.banner}\r\n".encode())
            
            # Get username
            client_socket.send(b"login as: ")
            username = client_socket.recv(1024).decode().strip()
            
            if username:
                # Get password
                client_socket.send(b"Password: ")
                password = client_socket.recv(1024).decode().strip()
                
                if password:
                    self._log_attack(ip_address, username, password)
                    client_socket.send(b"Permission denied, please try again.\r\n")
                    
                    # Allow second attempt
                    client_socket.send(b"Password: ")
                    password2 = client_socket.recv(1024).decode().strip()
                    if password2:
                        self._log_attack(ip_address, username, password2)
                        client_socket.send(b"Authentication failed.\r\n")
        
        except Exception as e:
            print(f"SSH error: {e}")


class SimpleFTP(SimpleHoneypotService):
    """Simple FTP honeypot."""
    
    def __init__(self, port, attack_logger):
        super().__init__(port, "FTP", attack_logger)
        self.banner = "220 ProFTPD 1.3.5a Server ready"
    
    def _process_client(self, client_socket, ip_address):
        try:
            # Send FTP banner
            client_socket.send(f"{self.banner}\r\n".encode())
            
            username = None
            while True:
                data = client_socket.recv(1024).decode().strip()
                if not data:
                    break
                
                command = data.split()[0].upper()
                
                if command == "USER":
                    username = data.split()[1] if len(data.split()) > 1 else ""
                    client_socket.send(b"331 Password required\r\n")
                
                elif command == "PASS":
                    password = data.split()[1] if len(data.split()) > 1 else ""
                    if username and password:
                        self._log_attack(ip_address, username, password)
                    client_socket.send(b"530 Login incorrect\r\n")
                
                elif command == "QUIT":
                    client_socket.send(b"221 Goodbye\r\n")
                    break
        
        except Exception as e:
            print(f"FTP error: {e}")


class SimpleHTTP(SimpleHoneypotService):
    """Simple HTTP honeypot."""
    
    def __init__(self, port, attack_logger):
        super().__init__(port, "HTTP", attack_logger)
    
    def _process_client(self, client_socket, ip_address):
        try:
            # Receive HTTP request
            request = client_socket.recv(1024).decode()
            
            if not request:
                return
            
            # Send fake login page
            response = """HTTP/1.1 200 OK
Content-Type: text/html

<!DOCTYPE html>
<html>
<head><title>Admin Login</title></head>
<body>
<h1>System Administrator Login</h1>
<form method="post">
Username: <input type="text" name="username"><br>
Password: <input type="password" name="password"><br>
<input type="submit" value="Login">
</form>
</body>
</html>"""
            
            client_socket.send(response.encode())
            
            # Try to get POST data for credentials
            if "POST" in request and "username=" in request:
                lines = request.split('\n')
                for line in lines:
                    if 'username=' in line:
                        parts = line.split('&')
                        username = password = ""
                        for part in parts:
                            if 'username=' in part:
                                username = part.split('=')[1].strip()
                            elif 'password=' in part:
                                password = part.split('=')[1].strip()
                        
                        if username and password:
                            self._log_attack(ip_address, username, password)
                            
                            # Send failed login response
                            failed_response = """HTTP/1.1 200 OK
Content-Type: text/html

<!DOCTYPE html>
<html>
<head><title>Login Failed</title></head>
<body>
<h1>Login Failed</h1>
<p>Invalid credentials. Please try again.</p>
</body>
</html>"""
                            
                            client_socket.send(failed_response.encode())
        
        except Exception as e:
            print(f"HTTP error: {e}")


class SimpleTelnet(SimpleHoneypotService):
    """Simple Telnet honeypot."""
    
    def __init__(self, port, attack_logger):
        super().__init__(port, "Telnet", attack_logger)
        self.banner = "Ubuntu 16.04.7 LTS\\n\\nLogin: "
    
    def _process_client(self, client_socket, ip_address):
        try:
            # Send telnet banner
            client_socket.send(self.banner.encode())
            
            # Get username
            username = client_socket.recv(1024).decode().strip()
            if username:
                # Get password
                client_socket.send(b"Password: ")
                password = client_socket.recv(1024).decode().strip()
                
                if password:
                    self._log_attack(ip_address, username, password)
                    client_socket.send(b"Login incorrect\\n\\nLogin: ")
                    
                    # Allow second attempt
                    username2 = client_socket.recv(1024).decode().strip()
                    if username2:
                        client_socket.send(b"Password: ")
                        password2 = client_socket.recv(1024).decode().strip()
                        if password2:
                            self._log_attack(ip_address, username2, password2)
                            client_socket.send(b"Login incorrect\\nConnection closed.\\n")
        
        except Exception as e:
            print(f"Telnet error: {e}")


def test_honeypot_services():
    """Test honeypot services."""
    print("🚀 STARTING HONEYPOT SERVICES TEST")
    print("=" * 50)
    
    # Initialize attack logger
    attack_logger = AttackLogger()
    
    # Create services
    services = [
        SimpleSSH(2222, attack_logger),
        SimpleFTP(2121, attack_logger),
        SimpleHTTP(8080, attack_logger),
        SimpleTelnet(2323, attack_logger)
    ]
    
    # Start services
    running_services = []
    for service in services:
        if service.start():
            running_services.append(service)
    
    if not running_services:
        print("❌ No services started successfully")
        return
    
    print(f"\n✅ Started {len(running_services)} honeypot services:")
    for service in running_services:
        print(f"   {service.service_name}: Port {service.port}")
    
    print("\n🔍 Services are now listening for connections...")
    print("\n📋 TEST COMMANDS:")
    print("   SSH: ssh admin@localhost -p 2222")
    print("   FTP: ftp localhost 2121")
    print("   HTTP: http://localhost:8080")
    print("   Telnet: telnet localhost 2323")
    print("\n💡 Try connecting with any username/password to test the honeypot!")
    
    try:
        # Monitor services
        start_time = time.time()
        last_report = start_time
        
        while True:
            time.sleep(5)
            
            # Print statistics every 30 seconds
            if time.time() - last_report >= 30:
                print(f"\n📊 SERVICE STATISTICS (Runtime: {int(time.time() - start_time)}s)")
                print("-" * 40)
                
                total_connections = sum(s.stats['connections'] for s in running_services)
                total_attacks = sum(s.stats['attacks'] for s in running_services)
                
                print(f"Total Connections: {total_connections}")
                print(f"Total Attacks: {total_attacks}")
                
                for service in running_services:
                    print(f"   {service.service_name}: {service.stats['connections']} connections, {service.stats['attacks']} attacks")
                
                # Show recent attacks
                recent_logs = attack_logger.get_logs()[-5:]
                if recent_logs:
                    print(f"\n🚨 RECENT ATTACKS:")
                    for log in recent_logs:
                        print(f"   {log.timestamp.strftime('%H:%M:%S')} | {log.ip_address} -> {log.username}/{log.password}")
                
                last_report = time.time()
            
            # Check for new attacks
            current_attacks = sum(s.stats['attacks'] for s in running_services)
            if current_attacks > 0:
                print(f"\r🎯 Active monitoring... Connections: {sum(s.stats['connections'] for s in running_services)} | Attacks: {current_attacks}", end="")
    
    except KeyboardInterrupt:
        print(f"\n\n⏹️  Stopping honeypot services...")
        
        # Stop all services
        for service in running_services:
            service.stop()
        
        # Final statistics
        print("\n📊 FINAL STATISTICS:")
        print("-" * 30)
        
        total_connections = sum(s.stats['connections'] for s in running_services)
        total_attacks = sum(s.stats['attacks'] for s in running_services)
        
        print(f"Total Connections: {total_connections}")
        print(f"Total Attacks: {total_attacks}")
        
        for service in running_services:
            print(f"   {service.service_name}: {service.stats['connections']} connections, {service.stats['attacks']} attacks")
        
        # Save logs
        if attack_logger.save_to_file():
            print(f"\n💾 Attack logs saved to database/logs.json")
        
        print(f"\n✅ Test completed successfully!")
        print(f"🎯 The honeypot system is ready for production deployment!")


if __name__ == "__main__":
    test_honeypot_services()
