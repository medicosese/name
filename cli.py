#!/usr/bin/env python3
"""
Simple CLI wrapper for Configuration Debugger
Provides quick access to common scanning operations
"""

import sys
import subprocess
from pathlib import Path

def print_usage():
    print("🔧 Configuration Debugger CLI")
    print("Usage: python3 cli.py [OPTION]")
    print()
    print("Options:")
    print("  quick        - Quick scan with default settings")
    print("  full         - Full scan with HTML report")
    print("  env          - Scan environment variables only")
    print("  web          - Start web interface")
    print("  help         - Show this help message")
    print()
    print("Examples:")
    print("  python3 cli.py quick")
    print("  python3 cli.py full")
    print("  python3 cli.py web")

def main():
    if len(sys.argv) != 2:
        print_usage()
        return
    
    option = sys.argv[1].lower()
    
    if option == "quick":
        print("🚀 Running quick configuration scan...")
        subprocess.run([
            "python3", "config_debugger.py", 
            "--max-files", "50", 
            "--analyze-files", "25"
        ])
    
    elif option == "full":
        print("🚀 Running full configuration scan with HTML report...")
        subprocess.run([
            "python3", "config_debugger.py", 
            "--format", "html",
            "--max-files", "200", 
            "--analyze-files", "100"
        ])
    
    elif option == "env":
        print("🚀 Scanning environment variables...")
        subprocess.run([
            "python3", "config_debugger.py", 
            "--max-files", "0",
            "--show-sensitive"
        ])
    
    elif option == "web":
        print("🚀 Starting web interface...")
        subprocess.run(["python3", "web_interface.py"])
    
    elif option == "help":
        print_usage()
    
    else:
        print(f"❌ Unknown option: {option}")
        print_usage()

if __name__ == "__main__":
    main()