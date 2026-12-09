#!/usr/bin/env python3
"""
Frontend Static File Server - Port 3000
Serves HTML/CSS/JS for the UI
"""
import http.server
import socketserver
import os
from pathlib import Path

# Serve from server/templates as static files
FRONTEND_DIR = Path(__file__).parent / "server" / "templates"
STATIC_DIR = Path(__file__).parent / "server" / "static"

class FrontendHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(FRONTEND_DIR), **kwargs)
    
    def end_headers(self):
        # Add CORS headers for API calls
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type, Authorization')
        super().end_headers()
    
    def do_OPTIONS(self):
        self.send_response(200)
        self.end_headers()
    
    def translate_path(self, path):
        # Serve static files from /static
        if path.startswith('/static/'):
            return str(STATIC_DIR / path[8:])
        # Serve HTML templates for UI routes
        if path in ['/ui', '/ui/', '/ui/register', '/ui/login', '/ui/drive', '/ui/settings', '/ui/admin']:
            if path.endswith('/') or path == '/ui':
                return str(FRONTEND_DIR / 'landing.html')
            elif path == '/ui/register':
                return str(FRONTEND_DIR / 'register.html')
            elif path == '/ui/login':
                return str(FRONTEND_DIR / 'login.html')
            elif path == '/ui/drive':
                return str(FRONTEND_DIR / 'drive.html')
            elif path == '/ui/settings':
                return str(FRONTEND_DIR / 'settings.html')
            elif path == '/ui/admin':
                return str(FRONTEND_DIR / 'admin.html')
        return super().translate_path(path)


if __name__ == "__main__":
    PORT = 3000
    os.chdir(FRONTEND_DIR)
    
    with socketserver.TCPServer(("", PORT), FrontendHandler) as httpd:
        print(f"Frontend server running at http://localhost:{PORT}")
        print(f"UI available at http://localhost:{PORT}/ui")
        httpd.serve_forever()