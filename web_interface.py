#!/usr/bin/env python3
"""
Web Interface for Configuration Debugger
A simple Flask web interface to run configuration scans and view reports
"""

import os
import json
import datetime
from flask import Flask, render_template_string, request, jsonify, send_file
from config_debugger import ConfigDebugger

app = Flask(__name__)

# HTML Template for the web interface
HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>Configuration Debugger</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        body { 
            font-family: Arial, sans-serif; 
            margin: 0; 
            padding: 20px; 
            background: #f5f5f5; 
        }
        .container { 
            max-width: 1200px; 
            margin: 0 auto; 
            background: white; 
            padding: 30px; 
            border-radius: 8px; 
            box-shadow: 0 2px 10px rgba(0,0,0,0.1); 
        }
        .header { 
            text-align: center; 
            color: #333; 
            border-bottom: 2px solid #007bff; 
            padding-bottom: 20px; 
            margin-bottom: 30px; 
        }
        .scan-form { 
            background: #f8f9fa; 
            padding: 20px; 
            border-radius: 5px; 
            margin-bottom: 30px; 
        }
        .form-group { 
            margin-bottom: 15px; 
        }
        label { 
            display: block; 
            margin-bottom: 5px; 
            font-weight: bold; 
        }
        input, select, textarea { 
            width: 100%; 
            padding: 8px; 
            border: 1px solid #ddd; 
            border-radius: 4px; 
            box-sizing: border-box; 
        }
        button { 
            background: #007bff; 
            color: white; 
            padding: 10px 20px; 
            border: none; 
            border-radius: 4px; 
            cursor: pointer; 
            font-size: 16px; 
        }
        button:hover { 
            background: #0056b3; 
        }
        .results { 
            margin-top: 20px; 
            padding: 20px; 
            background: #e8f5e8; 
            border-radius: 5px; 
            display: none; 
        }
        .error { 
            background: #f8d7da; 
            color: #721c24; 
            padding: 15px; 
            border-radius: 4px; 
            margin: 10px 0; 
        }
        .loading { 
            text-align: center; 
            color: #666; 
            font-style: italic; 
        }
        .summary-card { 
            background: white; 
            border: 1px solid #ddd; 
            border-radius: 5px; 
            padding: 15px; 
            margin: 10px 0; 
            box-shadow: 0 1px 3px rgba(0,0,0,0.1); 
        }
        .findings { 
            background: #fff3cd; 
            border-left: 4px solid #ffc107; 
            padding: 15px; 
            margin: 15px 0; 
        }
        .file-list { 
            max-height: 300px; 
            overflow-y: auto; 
            background: #f8f9fa; 
            padding: 15px; 
            border-radius: 5px; 
            margin: 10px 0; 
        }
        .env-var { 
            background: #e3f2fd; 
            padding: 8px; 
            margin: 5px 0; 
            border-radius: 3px; 
            font-family: monospace; 
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔧 Configuration Debugger</h1>
            <p>Scan and analyze application configuration files to diagnose connectivity issues</p>
        </div>
        
        <form class="scan-form" id="scanForm">
            <h3>Scan Configuration</h3>
            
            <div class="form-group">
                <label for="maxFiles">Maximum Files to Scan:</label>
                <input type="number" id="maxFiles" name="maxFiles" value="100" min="1" max="1000">
            </div>
            
            <div class="form-group">
                <label for="analyzeFiles">Maximum Files to Analyze:</label>
                <input type="number" id="analyzeFiles" name="analyzeFiles" value="50" min="1" max="200">
            </div>
            
            <div class="form-group">
                <label for="customLocations">Custom Scan Locations (one per line, optional):</label>
                <textarea id="customLocations" name="customLocations" rows="4" placeholder="/path/to/config&#10;/another/path"></textarea>
            </div>
            
            <div class="form-group">
                <label>
                    <input type="checkbox" id="showSensitive" name="showSensitive"> 
                    Show sensitive environment variables (unmasked)
                </label>
            </div>
            
            <div class="form-group">
                <label for="outputFormat">Report Format:</label>
                <select id="outputFormat" name="outputFormat">
                    <option value="json">JSON</option>
                    <option value="html">HTML</option>
                </select>
            </div>
            
            <button type="submit">🚀 Start Configuration Scan</button>
        </form>
        
        <div id="results" class="results">
            <div id="loading" class="loading" style="display: none;">
                ⏳ Scanning configuration files and environment variables...
            </div>
            <div id="scanResults" style="display: none;"></div>
        </div>
    </div>

    <script>
        document.getElementById('scanForm').addEventListener('submit', function(e) {
            e.preventDefault();
            
            const formData = new FormData(this);
            const data = {};
            
            // Convert form data to object
            for (let [key, value] of formData.entries()) {
                data[key] = value;
            }
            
            // Handle custom locations
            if (data.customLocations) {
                data.customLocations = data.customLocations.split('\\n').filter(line => line.trim());
            }
            
            // Handle checkbox
            data.showSensitive = document.getElementById('showSensitive').checked;
            
            // Show loading
            document.getElementById('results').style.display = 'block';
            document.getElementById('loading').style.display = 'block';
            document.getElementById('scanResults').style.display = 'none';
            
            // Make API call
            fetch('/scan', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify(data)
            })
            .then(response => response.json())
            .then(data => {
                document.getElementById('loading').style.display = 'none';
                document.getElementById('scanResults').style.display = 'block';
                displayResults(data);
            })
            .catch(error => {
                document.getElementById('loading').style.display = 'none';
                document.getElementById('scanResults').style.display = 'block';
                document.getElementById('scanResults').innerHTML = '<div class="error">Error: ' + error.message + '</div>';
            });
        });
        
        function displayResults(data) {
            const resultsDiv = document.getElementById('scanResults');
            
            if (data.error) {
                resultsDiv.innerHTML = '<div class="error">Error: ' + data.error + '</div>';
                return;
            }
            
            const summary = data.summary;
            const envVars = data.environment_variables || {};
            const configFiles = data.config_files || [];
            
            let html = `
                <h3>📊 Scan Summary</h3>
                <div class="summary-card">
                    <p><strong>Scan completed:</strong> ${summary.scan_timestamp}</p>
                    <p><strong>Environment variables found:</strong> ${summary.env_vars_found}</p>
                    <p><strong>Configuration files found:</strong> ${summary.config_files_found}</p>
                    <p><strong>Files with config data:</strong> ${summary.files_with_config_data}</p>
                    <p><strong>API endpoints found:</strong> ${summary.total_endpoints_found}</p>
                    <p><strong>Report saved to:</strong> ${data.report_path}</p>
                </div>
            `;
            
            if (Object.keys(envVars).length > 0) {
                html += '<h3>🌍 Environment Variables</h3><div class="file-list">';
                for (let [key, value] of Object.entries(envVars)) {
                    html += `<div class="env-var"><strong>${key}:</strong> ${value}</div>`;
                }
                html += '</div>';
            }
            
            if (configFiles.length > 0) {
                html += `<h3>📁 Configuration Files (showing first 20)</h3><div class="file-list">`;
                configFiles.slice(0, 20).forEach(file => {
                    html += `<div>${file}</div>`;
                });
                if (configFiles.length > 20) {
                    html += `<div><em>... and ${configFiles.length - 20} more files</em></div>`;
                }
                html += '</div>';
            }
            
            if (summary.sample_findings && Object.keys(summary.sample_findings).length > 0) {
                html += '<h3>🔍 Sample Findings</h3>';
                for (let [file, findings] of Object.entries(summary.sample_findings)) {
                    html += `<div class="findings">
                        <strong>File:</strong> ${file}<br>
                        <pre>${JSON.stringify(findings, null, 2)}</pre>
                    </div>`;
                }
            }
            
            html += `
                <div class="findings">
                    <strong>⚠️ Security Note:</strong> This report may contain sensitive information. 
                    Review carefully before sharing and ensure credentials are properly secured.
                </div>
            `;
            
            resultsDiv.innerHTML = html;
        }
    </script>
</body>
</html>
"""

@app.route('/')
def index():
    """Main page with scan form"""
    return render_template_string(HTML_TEMPLATE)

@app.route('/scan', methods=['POST'])
def scan_config():
    """Run configuration scan and return results"""
    try:
        data = request.get_json()
        
        # Initialize debugger
        debugger = ConfigDebugger(output_dir="/tmp")
        
        # Parse parameters
        max_files = int(data.get('maxFiles', 100))
        analyze_files = int(data.get('analyzeFiles', 50))
        show_sensitive = data.get('showSensitive', False)
        custom_locations = data.get('customLocations', [])
        output_format = data.get('outputFormat', 'json')
        
        # Run scan
        env_count = debugger.scan_environment_vars(filter_sensitive=not show_sensitive)
        file_count = debugger.find_config_files(
            custom_locations=custom_locations if custom_locations else None, 
            max_files=max_files
        )
        data_count = debugger.extract_config_data(analyze_files=analyze_files)
        summary = debugger.generate_report()
        report_path = debugger.save_results(format_type=output_format)
        
        return jsonify({
            'success': True,
            'summary': summary,
            'environment_variables': debugger.scan_results['environment_variables'],
            'config_files': debugger.scan_results['config_files'],
            'report_path': report_path
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/health')
def health():
    """Health check endpoint"""
    return jsonify({'status': 'healthy', 'timestamp': datetime.datetime.now().isoformat()})

if __name__ == '__main__':
    print("🚀 Starting Configuration Debugger Web Interface...")
    print("Access the web interface at: http://localhost:5000")
    app.run(host='0.0.0.0', port=5000, debug=True)