#!/usr/bin/env python3
"""
Configuration Debugger Tool
A comprehensive debugging utility for scanning and analyzing application configuration files
and environment settings to diagnose connectivity and configuration issues.
"""

import os
import json
import re
import argparse
import datetime
from pathlib import Path
from typing import Dict, List, Any

class ConfigDebugger:
    def __init__(self, output_dir: str = "/tmp"):
        self.output_dir = output_dir
        self.scan_results = {
            "scan_timestamp": datetime.datetime.now().isoformat(),
            "environment_variables": {},
            "config_files": [],
            "config_data": {},
            "scan_summary": {},
            "scan_options": {}
        }
    
    def scan_environment_vars(self, filter_sensitive: bool = True) -> int:
        """Scan environment variables for configuration data"""
        print("🔍 Scanning environment variables for configuration data...")
        
        env_vars = {}
        sensitive_patterns = ['password', 'secret', 'key', 'token'] if filter_sensitive else []
        
        for key, value in os.environ.items():
            if any(term in key.lower() for term in ['api', 'url', 'host', 'endpoint', 'config', 'db', 'database']):
                # Mask sensitive values
                if filter_sensitive and any(pattern in key.lower() for pattern in sensitive_patterns):
                    env_vars[key] = f"***MASKED*** (length: {len(value)})"
                else:
                    env_vars[key] = value
        
        self.scan_results["environment_variables"] = env_vars
        return len(env_vars)
    
    def find_config_files(self, custom_locations: List[str] = None, max_files: int = 100) -> int:
        """Locate configuration files in specified directories"""
        print("📁 Searching for configuration files...")
        
        default_locations = [
            "/etc", 
            "/home", 
            "/opt", 
            "/var/lib",
            os.path.expanduser("~/.config"),
            os.path.expanduser("~"),
            "."  # Current directory
        ]
        
        config_locations = custom_locations if custom_locations is not None else default_locations
        
        found_files = []
        config_extensions = ['.conf', '.config', '.json', '.yml', '.yaml', '.env', '.ini', '.properties', '.toml']
        
        for location in config_locations:
            if os.path.exists(location):
                try:
                    for root, dirs, files in os.walk(location):
                        # Skip hidden directories and common non-config directories
                        dirs[:] = [d for d in dirs if not d.startswith('.') and d not in ['node_modules', '__pycache__', '.git']]
                        
                        for file in files:
                            if any(file.endswith(ext) for ext in config_extensions):
                                full_path = os.path.join(root, file)
                                try:
                                    # Check if file is readable
                                    with open(full_path, 'r', errors='ignore') as f:
                                        f.read(1)  # Try to read first byte
                                    found_files.append(full_path)
                                except:
                                    continue
                                
                                if len(found_files) >= max_files:
                                    break
                        
                        if len(found_files) >= max_files:
                            break
                except (PermissionError, OSError):
                    continue
        
        self.scan_results["config_files"] = found_files
        return len(found_files)
    
    def extract_config_data(self, analyze_files: int = 50) -> int:
        """Extract relevant configuration data from found files"""
        print("⚙️  Extracting configuration data from files...")
        
        config_data = {}
        patterns = {
            'api_endpoints': r'https?://[a-zA-Z0-9.-]+(?:/[a-zA-Z0-9./_-]*)?',
            'potential_credentials': r'(api[_-]?key|token|secret|auth|password)[=:\s]+["\']?([a-zA-Z0-9._-]+)',
            'host_addresses': r'(?:host|server|endpoint)[=:\s]+["\']?([a-zA-Z0-9.-]+)',
            'port_configs': r'(?:port|listen)[=:\s]+["\']?(\d+)',
            'database_urls': r'(?:database|db)[_-]?url[=:\s]+["\']?([^"\'\s]+)',
            'email_configs': r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
        }
        
        files_to_analyze = self.scan_results["config_files"][:analyze_files]
        
        for file_path in files_to_analyze:
            try:
                with open(file_path, 'r', errors='ignore') as f:
                    content = f.read(10000)  # Read first 10KB to avoid huge files
                    
                    file_findings = {}
                    for key, pattern in patterns.items():
                        matches = re.findall(pattern, content, re.IGNORECASE)
                        if matches:
                            # Clean up and deduplicate matches
                            if key == 'potential_credentials':
                                # For credentials, show key name but mask value
                                file_findings[key] = [f"{match[0]}=***MASKED***" for match in matches[:5]]
                            else:
                                # Remove duplicates and limit results
                                unique_matches = list(set(matches))[:10]
                                file_findings[key] = unique_matches
                    
                    if file_findings:
                        config_data[file_path] = file_findings
                        
            except Exception as e:
                continue
        
        self.scan_results["config_data"] = config_data
        return len(config_data)
    
    def generate_report(self) -> Dict[str, Any]:
        """Generate a comprehensive summary report"""
        print("📊 Generating configuration scan report...")
        
        summary = {
            "scan_timestamp": self.scan_results["scan_timestamp"],
            "env_vars_found": len(self.scan_results["environment_variables"]),
            "config_files_found": len(self.scan_results["config_files"]),
            "files_with_config_data": len(self.scan_results.get("config_data", {})),
            "total_endpoints_found": 0,
            "total_credentials_found": 0,
            "sample_findings": {}
        }
        
        # Count total findings
        for file_data in self.scan_results.get("config_data", {}).values():
            summary["total_endpoints_found"] += len(file_data.get("api_endpoints", []))
            summary["total_credentials_found"] += len(file_data.get("potential_credentials", []))
        
        # Add sample findings for quick review
        if self.scan_results.get("config_data"):
            sample_files = list(self.scan_results["config_data"].keys())[:3]
            for file in sample_files:
                summary["sample_findings"][file] = self.scan_results["config_data"][file]
        
        self.scan_results["scan_summary"] = summary
        return summary
    
    def save_results(self, format_type: str = "json") -> str:
        """Save results to a report file"""
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        report_path = ""
        
        if format_type.lower() == "json":
            report_path = f"{self.output_dir}/config_debug_report_{timestamp}.json"
            with open(report_path, 'w') as f:
                json.dump(self.scan_results, f, indent=2)
        
        elif format_type.lower() == "html":
            report_path = f"{self.output_dir}/config_debug_report_{timestamp}.html"
            self._generate_html_report(report_path)
        
        else:
            report_path = f"{self.output_dir}/config_debug_report_{timestamp}.json"
            with open(report_path, 'w') as f:
                json.dump(self.scan_results, f, indent=2)
        
        print(f"✅ Scan complete. Report saved to: {report_path}")
        return report_path
    
    def _generate_html_report(self, file_path: str):
        """Generate an HTML report"""
        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Configuration Debug Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; }}
        .header {{ background: #f4f4f4; padding: 20px; border-radius: 5px; }}
        .section {{ margin: 20px 0; }}
        .file-list {{ background: #f9f9f9; padding: 15px; border-radius: 5px; }}
        .finding {{ background: #e8f5e8; margin: 10px 0; padding: 10px; border-radius: 3px; }}
        .warning {{ background: #fff3cd; border-left: 4px solid #ffc107; padding: 10px; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔧 Configuration Debug Report</h1>
        <p><strong>Generated:</strong> {self.scan_results['scan_timestamp']}</p>
    </div>
    
    <div class="section">
        <h2>📊 Summary</h2>
        <ul>
            <li>Environment Variables Found: {self.scan_results['scan_summary']['env_vars_found']}</li>
            <li>Configuration Files Found: {self.scan_results['scan_summary']['config_files_found']}</li>
            <li>Files with Config Data: {self.scan_results['scan_summary']['files_with_config_data']}</li>
            <li>Total Endpoints Found: {self.scan_results['scan_summary']['total_endpoints_found']}</li>
        </ul>
    </div>
    
    <div class="section">
        <h2>🌍 Environment Variables</h2>
        <div class="file-list">
            {'<br>'.join([f"<strong>{k}:</strong> {v}" for k, v in self.scan_results['environment_variables'].items()])}
        </div>
    </div>
    
    <div class="section">
        <h2>📁 Configuration Files</h2>
        <div class="file-list">
            {'<br>'.join(self.scan_results['config_files'][:20])}
            {'<br><em>... and more</em>' if len(self.scan_results['config_files']) > 20 else ''}
        </div>
    </div>
    
    <div class="warning">
        <strong>⚠️ Security Note:</strong> This report may contain sensitive information. 
        Review carefully before sharing and ensure credentials are properly secured.
    </div>
</body>
</html>
        """
        
        with open(file_path, 'w') as f:
            f.write(html_content)

def main():
    parser = argparse.ArgumentParser(description="Configuration Debugger Tool")
    parser.add_argument("--output-dir", default="/tmp", help="Output directory for reports")
    parser.add_argument("--format", choices=["json", "html"], default="json", help="Report format")
    parser.add_argument("--max-files", type=int, default=100, help="Maximum config files to scan")
    parser.add_argument("--analyze-files", type=int, default=50, help="Maximum files to analyze for content")
    parser.add_argument("--show-sensitive", action="store_true", help="Show sensitive environment variables")
    parser.add_argument("--locations", nargs="+", help="Custom locations to scan")
    
    args = parser.parse_args()
    
    print("🚀 Starting Configuration Debugger...")
    print("This tool helps developers debug configuration and connectivity issues")
    print("=" * 60)
    
    debugger = ConfigDebugger(output_dir=args.output_dir)
    
    # Store scan options
    debugger.scan_results["scan_options"] = {
        "max_files": args.max_files,
        "analyze_files": args.analyze_files,
        "show_sensitive": args.show_sensitive,
        "custom_locations": args.locations,
        "output_format": args.format
    }
    
    # Execute scan phases
    env_count = debugger.scan_environment_vars(filter_sensitive=not args.show_sensitive)
    file_count = debugger.find_config_files(custom_locations=args.locations, max_files=args.max_files)
    data_count = debugger.extract_config_data(analyze_files=args.analyze_files)
    summary = debugger.generate_report()
    report_file = debugger.save_results(format_type=args.format)
    
    print("=" * 60)
    print("📋 SCAN SUMMARY:")
    print(f"   Environment variables found: {env_count}")
    print(f"   Configuration files found: {file_count}")
    print(f"   Files with config data: {data_count}")
    print(f"   Total API endpoints found: {summary['total_endpoints_found']}")
    print(f"   Report location: {report_file}")
    print("=" * 60)
    
    return report_file

if __name__ == "__main__":
    main()