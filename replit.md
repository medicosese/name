# Configuration Debugger Tool

## Overview
A comprehensive debugging utility for scanning and analyzing application configuration files and environment settings to diagnose connectivity and configuration issues. The tool helps developers identify where API endpoints, credentials, and other configuration data are stored to ensure proper configuration management.

## Recent Changes
- **2025-09-03**: Created enhanced configuration scanner with web interface
- Added comprehensive CLI tool with multiple scanning options
- Implemented both JSON and HTML report generation
- Added web-based interface for easy scanning and report viewing
- Enhanced security with credential masking and sensitivity controls

## Project Architecture

### Core Components
1. **config_debugger.py** - Main configuration scanning engine
2. **web_interface.py** - Flask-based web interface
3. **cli.py** - Simple command-line wrapper

### Key Features
- Environment variable scanning with sensitivity filtering
- Configuration file discovery across system directories
- Pattern-based extraction of API endpoints, credentials, hosts, and ports
- Multiple output formats (JSON, HTML)
- Web interface for interactive scanning
- Comprehensive CLI with various scan modes

### Scan Capabilities
- Scans common configuration file types (.conf, .config, .json, .yml, .yaml, .env, .ini, .properties, .toml)
- Detects API endpoints, potential credentials, host addresses, port configurations, database URLs, and email configs
- Configurable scan depth and file limits
- Smart filtering to avoid common non-config directories

## Usage

### Web Interface
Access at http://localhost:5000 when the workflow is running.

### Command Line
- Quick scan: `python3 cli.py quick`
- Full scan with HTML: `python3 cli.py full`
- Environment only: `python3 cli.py env`
- Start web interface: `python3 cli.py web`

### Direct Usage
```bash
python3 config_debugger.py --format html --max-files 100 --analyze-files 50
```

## Security Notes
- Sensitive credentials are automatically masked in reports
- Use `--show-sensitive` flag only in secure environments
- Reports may contain sensitive information - review before sharing
- Web interface provides additional security controls

## Current State
- ✅ Configuration scanner engine complete
- ✅ Web interface operational with tabbed design
- ✅ CLI wrapper functional
- ✅ HTML and JSON export working
- ✅ Flask web server running on port 5000
- ✅ Complete APK analysis functionality integrated:
  - JADX for Java decompilation with code viewing
  - APKtool for resource extraction and manifest analysis
  - Androguard for advanced security analysis
  - Analysis session management and history
  - Comprehensive security vulnerability detection

## APK Analysis Features
- **File Upload**: Drag & drop or click to upload APK files (max 100MB)
- **JADX Integration**: High-quality Java source code decompilation
- **APKtool Integration**: Complete resource extraction and decoded Android manifest
- **Security Analysis**: Advanced threat detection using Androguard
- **Interactive Results**: Click-to-view Java files, detailed manifest analysis
- **Session History**: View and revisit previous analysis sessions
- **Risk Assessment**: Permission analysis with security risk scoring

## Security Analysis Capabilities
- Permission analysis with dangerous permission highlighting
- Vulnerability detection (debug mode, backup settings, exported components)
- Suspicious API call detection (network, crypto, execution, SMS, location)
- String analysis for potential credentials and URLs
- Code complexity metrics
- Network and cryptographic usage patterns