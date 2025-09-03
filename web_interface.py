#!/usr/bin/env python3
"""
Web Interface for Configuration Debugger
A simple Flask web interface to run configuration scans and view reports
"""

import os
import json
import datetime
import time
from flask import Flask, render_template_string, request, jsonify, send_file, redirect, url_for
from werkzeug.utils import secure_filename
from config_debugger import ConfigDebugger
from apk_analyzer import APKAnalyzer

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024  # 100MB max file size

# Initialize analyzers
apk_analyzer = APKAnalyzer()

# HTML Template for the web interface
HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>Cybersecurity Analysis Suite</title>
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
        .tabs {
            display: flex;
            border-bottom: 1px solid #ddd;
            margin-bottom: 20px;
        }
        .tab {
            background: #f8f9fa;
            border: 1px solid #ddd;
            border-bottom: none;
            padding: 12px 24px;
            cursor: pointer;
            margin-right: 2px;
            border-radius: 5px 5px 0 0;
        }
        .tab.active {
            background: white;
            border-bottom: 1px solid white;
            margin-bottom: -1px;
        }
        .tab-content {
            display: none;
        }
        .tab-content.active {
            display: block;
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
        .upload-area {
            border: 2px dashed #ddd;
            border-radius: 5px;
            padding: 40px;
            text-align: center;
            margin-bottom: 20px;
            cursor: pointer;
        }
        .upload-area:hover {
            border-color: #007bff;
            background: #f8f9fa;
        }
        .upload-area.dragover {
            border-color: #007bff;
            background: #e3f2fd;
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
        .apk-info {
            background: #e8f5e8;
            padding: 15px;
            border-radius: 5px;
            margin: 10px 0;
        }
        .progress-bar {
            width: 100%;
            height: 20px;
            background: #f0f0f0;
            border-radius: 10px;
            overflow: hidden;
            margin: 10px 0;
        }
        .progress-fill {
            height: 100%;
            background: linear-gradient(90deg, #007bff, #0056b3);
            transition: width 0.3s ease;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Cybersecurity Analysis Suite</h1>
            <p>Configuration debugging and APK reverse engineering toolkit</p>
        </div>
        
        <div class="tabs">
            <div class="tab active" onclick="switchTab('config')">📊 Configuration Scanner</div>
            <div class="tab" onclick="switchTab('apk')">📱 APK Analyzer</div>
            <div class="tab" onclick="switchTab('history')">📂 Analysis History</div>
        </div>
        
        <div id="config-tab" class="tab-content active">
        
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
        
        <div id="apk-tab" class="tab-content">
            <div class="scan-form">
                <h3>📱 APK Analysis</h3>
                <p>Upload an APK file for comprehensive reverse engineering analysis</p>
                
                <div class="upload-area" id="uploadArea">
                    <div>
                        <p>📎 Drag & drop APK file here or click to browse</p>
                        <p><small>Maximum file size: 100MB</small></p>
                    </div>
                    <input type="file" id="apkFile" accept=".apk" style="display: none;">
                </div>
                
                <button id="analyzeBtn" style="display: none;">🔍 Analyze APK</button>
                
                <div id="apkProgress" style="display: none;">
                    <div class="progress-bar">
                        <div class="progress-fill" id="progressFill" style="width: 0%;"></div>
                    </div>
                    <p id="progressText">Initializing analysis...</p>
                </div>
            </div>
            
            <div id="apkResults" class="results">
                <div id="apkAnalysis" style="display: none;"></div>
            </div>
        </div>
        
        <div id="history-tab" class="tab-content">
            <div class="scan-form">
                <h3>📂 Analysis History</h3>
                <p>View and review previous analysis sessions.</p>
                
                <button onclick="loadAnalysisHistory()" style="margin-bottom: 20px;">🔄 Refresh History</button>
            </div>
            
            <div id="historyResults" class="results">
                <div id="historyLoading" style="display: none;">
                    <div class="loading">🔄 Loading analysis history...</div>
                </div>
                <div id="historyList" style="display: none;"></div>
            </div>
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
        
        
        // APK upload functionality
        const uploadArea = document.getElementById('uploadArea');
        const apkFileInput = document.getElementById('apkFile');
        const analyzeBtn = document.getElementById('analyzeBtn');
        
        uploadArea.addEventListener('click', () => {
            apkFileInput.click();
        });
        
        uploadArea.addEventListener('dragover', (e) => {
            e.preventDefault();
            uploadArea.classList.add('dragover');
        });
        
        uploadArea.addEventListener('dragleave', () => {
            uploadArea.classList.remove('dragover');
        });
        
        uploadArea.addEventListener('drop', (e) => {
            e.preventDefault();
            uploadArea.classList.remove('dragover');
            
            const files = e.dataTransfer.files;
            if (files.length > 0) {
                apkFileInput.files = files;
                handleFileSelection();
            }
        });
        
        apkFileInput.addEventListener('change', handleFileSelection);
        
        function handleFileSelection() {
            const file = apkFileInput.files[0];
            if (file) {
                document.querySelector('#uploadArea div').innerHTML = `
                    <p>📱 Selected: ${file.name}</p>
                    <p><small>Size: ${(file.size / 1024 / 1024).toFixed(2)} MB</small></p>
                `;
                analyzeBtn.style.display = 'block';
            }
        }
        
        analyzeBtn.addEventListener('click', function() {
            const file = apkFileInput.files[0];
            if (!file) return;
            
            const formData = new FormData();
            formData.append('apk_file', file);
            
            // Show progress
            document.getElementById('apkProgress').style.display = 'block';
            document.getElementById('apkResults').style.display = 'block';
            analyzeBtn.style.display = 'none';
            
            updateProgress(20, 'Uploading APK file...');
            
            fetch('/upload_apk', {
                method: 'POST',
                body: formData
            })
            .then(response => response.json())
            .then(data => {
                if (data.error) {
                    throw new Error(data.error);
                }
                displayAPKResults(data);
            })
            .catch(error => {
                document.getElementById('apkAnalysis').innerHTML = 
                    `<div class="error">Error: ${error.message}</div>`;
                document.getElementById('apkAnalysis').style.display = 'block';
            })
            .finally(() => {
                document.getElementById('apkProgress').style.display = 'none';
                analyzeBtn.style.display = 'block';
            });
        });
        
        function updateProgress(percent, text) {
            document.getElementById('progressFill').style.width = percent + '%';
            document.getElementById('progressText').textContent = text;
        }
        
        function displayAPKResults(data) {
            const resultsDiv = document.getElementById('apkAnalysis');
            
            let html = `
                <h3>📱 APK Analysis Results</h3>
                <div class="apk-info">
                    <h4>Basic Information</h4>
                    <p><strong>File:</strong> ${data.filename}</p>
                    <p><strong>Size:</strong> ${(data.basic_analysis.file_info.file_size / 1024 / 1024).toFixed(2)} MB</p>
                    <p><strong>Files in APK:</strong> ${data.basic_analysis.file_info.total_files}</p>
                    <p><strong>Valid APK:</strong> ${data.validation.is_valid ? '✅ Yes' : '❌ No'}</p>
                </div>
            `;
            
            if (data.basic_analysis.structure) {
                html += `
                    <div class="apk-info">
                        <h4>APK Structure</h4>
                        <p><strong>DEX Files:</strong> ${data.basic_analysis.structure.dex_files.length}</p>
                        <p><strong>Has Native Libraries:</strong> ${data.basic_analysis.structure.has_native_libs ? 'Yes' : 'No'}</p>
                        <p><strong>Has Resources:</strong> ${data.basic_analysis.structure.has_resources ? 'Yes' : 'No'}</p>
                        <p><strong>Has Assets:</strong> ${data.basic_analysis.structure.has_assets ? 'Yes' : 'No'}</p>
                    </div>
                `;
                
                if (data.basic_analysis.structure.file_types) {
                    html += '<div class="apk-info"><h4>File Types</h4>';
                    Object.entries(data.basic_analysis.structure.file_types).forEach(([ext, count]) => {
                        html += `<p><strong>${ext || 'No extension'}:</strong> ${count} files</p>`;
                    });
                    html += '</div>';
                }
            }
            
            if (data.basic_analysis.certificates && data.basic_analysis.certificates.signed) {
                html += `
                    <div class="apk-info">
                        <h4>Security Information</h4>
                        <p><strong>Signed:</strong> ✅ Yes</p>
                        <p><strong>Certificate files:</strong> ${data.basic_analysis.certificates.cert_files.length}</p>
                    </div>
                `;
            }
            
            // JADX Decompilation Results
            if (data.jadx_analysis) {
                if (data.jadx_analysis.success) {
                    html += `
                        <div class="apk-info">
                            <h4>🎯 JADX Decompilation Results</h4>
                            <p><strong>Status:</strong> ✅ Success</p>
                            <p><strong>Java Files Generated:</strong> ${data.jadx_analysis.java_files}</p>
                            <p><strong>Resources Extracted:</strong> ${data.jadx_analysis.resources_extracted ? 'Yes' : 'No'}</p>
                        </div>
                    `;
                    
                    // Show sample Java files
                    if (data.jadx_analysis.sample_java_files && data.jadx_analysis.sample_java_files.length > 0) {
                        html += `
                            <div class="apk-info">
                                <h4>📄 Sample Java Files (click to view)</h4>
                                <div class="file-list">
                        `;
                        data.jadx_analysis.sample_java_files.forEach(file => {
                            html += `<div style="cursor: pointer; padding: 5px; border-bottom: 1px solid #eee;" 
                                          onclick="viewJavaFile('${data.session_id}', '${file}')">
                                       📄 ${file}
                                     </div>`;
                        });
                        html += '</div></div>';
                    }
                } else {
                    html += `
                        <div class="apk-info">
                            <h4>🎯 JADX Decompilation Results</h4>
                            <p><strong>Status:</strong> ❌ Failed</p>
                            <p><strong>Errors:</strong> ${data.jadx_analysis.errors.join(', ')}</p>
                        </div>
                    `;
                }
            }
            
            // APKtool Results
            if (data.apktool_analysis) {
                if (data.apktool_analysis.success) {
                    html += `
                        <div class="apk-info">
                            <h4>🔧 APKtool Analysis Results</h4>
                            <p><strong>Status:</strong> ✅ Success</p>
                            <p><strong>Manifest Decoded:</strong> ${data.apktool_analysis.manifest_decoded ? 'Yes' : 'No'}</p>
                            <p><strong>Resources Extracted:</strong> ${data.apktool_analysis.resources_extracted ? 'Yes' : 'No'}</p>
                            <p><strong>Smali Files:</strong> ${data.apktool_analysis.smali_files}</p>
                    `;
                    
                    if (data.apktool_analysis.resource_files) {
                        html += `<p><strong>Resource Files:</strong> ${data.apktool_analysis.resource_files}</p>`;
                    }
                    
                    html += '</div>';
                    
                    // Show manifest information
                    if (data.apktool_analysis.manifest_info) {
                        const manifest = data.apktool_analysis.manifest_info;
                        html += `
                            <div class="apk-info">
                                <h4>📋 Android Manifest Analysis</h4>
                                <p><strong>Package:</strong> ${manifest.package_name}</p>
                                <p><strong>Version:</strong> ${manifest.version_name} (${manifest.version_code})</p>
                                <p><strong>Min SDK:</strong> ${manifest.min_sdk}</p>
                                <p><strong>Target SDK:</strong> ${manifest.target_sdk}</p>
                                <p><strong>Debuggable:</strong> ${manifest.application_info?.debuggable === 'true' ? '⚠️ Yes' : '✅ No'}</p>
                                <p><strong>Allow Backup:</strong> ${manifest.application_info?.allowBackup === 'true' ? '⚠️ Yes' : '✅ No'}</p>
                        `;
                        
                        if (manifest.permissions && manifest.permissions.length > 0) {
                            html += `
                                <div style="margin-top: 10px;">
                                    <strong>Permissions (${manifest.permissions.length}):</strong>
                                    <div style="max-height: 150px; overflow-y: auto; background: #f8f9fa; padding: 10px; border-radius: 4px; margin-top: 5px;">
                            `;
                            manifest.permissions.forEach(perm => {
                                const permName = perm.split('.').pop();
                                const isDangerous = ['CAMERA', 'RECORD_AUDIO', 'ACCESS_FINE_LOCATION', 'READ_CONTACTS', 'SEND_SMS'].includes(permName);
                                html += `<div style="font-family: monospace; font-size: 0.9em; ${isDangerous ? 'color: #dc3545; font-weight: bold;' : ''}">${perm}</div>`;
                            });
                            html += '</div></div>';
                        }
                        
                        if (manifest.activities && manifest.activities.length > 0) {
                            html += `
                                <div style="margin-top: 10px;">
                                    <strong>Activities (${manifest.activities.length}):</strong>
                                    <div style="max-height: 100px; overflow-y: auto; background: #f8f9fa; padding: 10px; border-radius: 4px; margin-top: 5px;">
                            `;
                            manifest.activities.slice(0, 10).forEach(activity => {
                                const exported = activity.exported === 'true' ? ' (exported)' : '';
                                html += `<div style="font-family: monospace; font-size: 0.9em;">${activity.name}${exported}</div>`;
                            });
                            if (manifest.activities.length > 10) {
                                html += `<div style="font-style: italic;">... and ${manifest.activities.length - 10} more</div>`;
                            }
                            html += '</div></div>';
                        }
                        
                        html += '</div>';
                    }
                } else {
                    html += `
                        <div class="apk-info">
                            <h4>🔧 APKtool Analysis Results</h4>
                            <p><strong>Status:</strong> ❌ Failed</p>
                            <p><strong>Errors:</strong> ${data.apktool_analysis.errors.join(', ')}</p>
                        </div>
                    `;
                }
            }
            
            // Security Analysis Results
            if (data.security_analysis) {
                if (data.security_analysis.success) {
                    html += `
                        <div class="apk-info">
                            <h4>🔒 Security Analysis (Androguard)</h4>
                            <p><strong>Status:</strong> ✅ Analysis Complete</p>
                    `;
                    
                    // Permissions analysis
                    if (data.security_analysis.permissions_analysis) {
                        const perms = data.security_analysis.permissions_analysis;
                        const riskLevel = perms.risk_score > 10 ? 'High' : perms.risk_score > 5 ? 'Medium' : 'Low';
                        const riskColor = perms.risk_score > 10 ? '#dc3545' : perms.risk_score > 5 ? '#ffc107' : '#28a745';
                        
                        html += `
                            <p><strong>Risk Level:</strong> <span style="color: ${riskColor}; font-weight: bold;">${riskLevel} (${perms.risk_score})</span></p>
                            <p><strong>Total Permissions:</strong> ${perms.total_permissions}</p>
                            <p><strong>Dangerous Permissions:</strong> ${perms.dangerous_permissions.length}</p>
                            <p><strong>Custom Permissions:</strong> ${perms.custom_permissions.length}</p>
                        `;
                    }
                    
                    // Code complexity
                    if (data.security_analysis.code_complexity) {
                        const complexity = data.security_analysis.code_complexity;
                        html += `
                            <p><strong>Classes:</strong> ${complexity.total_classes}</p>
                            <p><strong>Methods:</strong> ${complexity.total_methods}</p>
                            <p><strong>DEX Files:</strong> ${complexity.dex_files}</p>
                        `;
                    }
                    
                    html += '</div>';
                    
                    // Vulnerabilities
                    if (data.security_analysis.vulnerabilities && data.security_analysis.vulnerabilities.length > 0) {
                        html += `
                            <div class="apk-info">
                                <h4>⚠️ Security Vulnerabilities</h4>
                        `;
                        data.security_analysis.vulnerabilities.forEach(vuln => {
                            const severityColor = vuln.severity === 'High' ? '#dc3545' : vuln.severity === 'Medium' ? '#ffc107' : '#6c757d';
                            html += `
                                <div style="border-left: 4px solid ${severityColor}; padding-left: 10px; margin: 10px 0;">
                                    <strong>${vuln.type}</strong> 
                                    <span style="color: ${severityColor};">[${vuln.severity}]</span><br>
                                    <small>${vuln.description}</small>
                                </div>
                            `;
                        });
                        html += '</div>';
                    }
                    
                    // Network calls
                    if (data.security_analysis.network_calls && data.security_analysis.network_calls.length > 0) {
                        html += `
                            <div class="apk-info">
                                <h4>🌐 Network API Calls (${data.security_analysis.network_calls.length})</h4>
                                <div style="max-height: 150px; overflow-y: auto; background: #f8f9fa; padding: 10px; border-radius: 4px;">
                        `;
                        data.security_analysis.network_calls.slice(0, 10).forEach(call => {
                            html += `<div style="font-family: monospace; font-size: 0.9em; margin: 2px 0;">
                                       ${call.class} → ${call.api}
                                     </div>`;
                        });
                        html += '</div></div>';
                    }
                    
                    // Crypto usage
                    if (data.security_analysis.crypto_usage && data.security_analysis.crypto_usage.length > 0) {
                        html += `
                            <div class="apk-info">
                                <h4>🔐 Cryptographic API Usage (${data.security_analysis.crypto_usage.length})</h4>
                                <div style="max-height: 100px; overflow-y: auto; background: #f8f9fa; padding: 10px; border-radius: 4px;">
                        `;
                        data.security_analysis.crypto_usage.slice(0, 10).forEach(call => {
                            html += `<div style="font-family: monospace; font-size: 0.9em; margin: 2px 0;">
                                       ${call.class} → ${call.api}
                                     </div>`;
                        });
                        html += '</div></div>';
                    }
                    
                    // Suspicious strings summary
                    if (data.security_analysis.suspicious_strings && data.security_analysis.suspicious_strings.length > 0) {
                        const stringsByCategory = {};
                        data.security_analysis.suspicious_strings.forEach(s => {
                            stringsByCategory[s.category] = (stringsByCategory[s.category] || 0) + 1;
                        });
                        
                        html += `
                            <div class="apk-info">
                                <h4>🔍 Suspicious Strings Found (${data.security_analysis.suspicious_strings.length})</h4>
                                <div style="display: flex; flex-wrap: wrap; gap: 10px;">
                        `;
                        
                        Object.entries(stringsByCategory).forEach(([category, count]) => {
                            const categoryColor = category === 'credential' ? '#dc3545' : category === 'url' ? '#17a2b8' : '#6c757d';
                            html += `<span style="background: ${categoryColor}; color: white; padding: 4px 8px; border-radius: 4px; font-size: 0.8em;">
                                       ${category}: ${count}
                                     </span>`;
                        });
                        
                        html += '</div></div>';
                    }
                    
                } else {
                    html += `
                        <div class="apk-info">
                            <h4>🔒 Security Analysis</h4>
                            <p><strong>Status:</strong> ❌ Failed</p>
                            <p><strong>Errors:</strong> ${data.security_analysis.errors.join(', ')}</p>
                        </div>
                    `;
                }
            }
            
            html += `
                <div class="findings">
                    <strong>📊 Analysis Summary:</strong><br>
                    Session ID: ${data.session_id}<br>
                    Analysis completed at: ${new Date().toLocaleString()}
                </div>
            `;
            
            resultsDiv.innerHTML = html;
            resultsDiv.style.display = 'block';
        }
        
        // Function to view Java file content
        function viewJavaFile(sessionId, filePath) {
            fetch(`/get_java_file/${sessionId}/${encodeURIComponent(filePath)}`)
            .then(response => response.json())
            .then(data => {
                if (data.error) {
                    alert('Error loading file: ' + data.error);
                    return;
                }
                
                // Create modal to display Java code
                const modal = document.createElement('div');
                modal.style.cssText = `
                    position: fixed; top: 0; left: 0; width: 100%; height: 100%; 
                    background: rgba(0,0,0,0.8); z-index: 1000; 
                    display: flex; align-items: center; justify-content: center;
                `;
                
                const content = document.createElement('div');
                content.style.cssText = `
                    background: white; width: 90%; height: 80%; 
                    border-radius: 8px; overflow: hidden; 
                    display: flex; flex-direction: column;
                `;
                
                content.innerHTML = `
                    <div style="padding: 20px; border-bottom: 1px solid #ddd; display: flex; justify-content: space-between; align-items: center;">
                        <h3>📄 ${data.file_path}</h3>
                        <button onclick="this.closest('[style*=\"position: fixed\"]').remove()" 
                                style="background: #dc3545; color: white; border: none; padding: 8px 16px; border-radius: 4px; cursor: pointer;">
                            Close
                        </button>
                    </div>
                    <div style="flex: 1; overflow: auto; padding: 20px;">
                        <pre style="background: #f8f9fa; padding: 15px; border-radius: 4px; overflow: auto; font-family: 'Courier New', monospace; line-height: 1.4;">
                            <code>${escapeHtml(data.content)}</code>
                        </pre>
                    </div>
                    <div style="padding: 10px 20px; background: #f8f9fa; border-top: 1px solid #ddd;">
                        <small>File size: ${data.size} characters</small>
                    </div>
                `;
                
                modal.appendChild(content);
                document.body.appendChild(modal);
                
                // Close modal when clicking outside
                modal.addEventListener('click', function(e) {
                    if (e.target === modal) {
                        modal.remove();
                    }
                });
            })
            .catch(error => {
                alert('Error: ' + error.message);
            });
        }
        
        // Helper function to escape HTML
        function escapeHtml(text) {
            const div = document.createElement('div');
            div.textContent = text;
            return div.innerHTML;
        }
        
        // History functionality
        function loadAnalysisHistory() {
            document.getElementById('historyLoading').style.display = 'block';
            document.getElementById('historyList').style.display = 'none';
            
            fetch('/list_sessions')
            .then(response => response.json())
            .then(data => {
                document.getElementById('historyLoading').style.display = 'none';
                document.getElementById('historyList').style.display = 'block';
                displayHistoryList(data.sessions || []);
            })
            .catch(error => {
                document.getElementById('historyLoading').style.display = 'none';
                document.getElementById('historyList').style.display = 'block';
                document.getElementById('historyList').innerHTML = '<div class="error">Error loading history: ' + error.message + '</div>';
            });
        }
        
        function displayHistoryList(sessions) {
            const historyDiv = document.getElementById('historyList');
            
            if (sessions.length === 0) {
                historyDiv.innerHTML = '<div class="scan-form"><p>No analysis sessions found. Upload and analyze an APK file to get started!</p></div>';
                return;
            }
            
            let html = '<h3>📋 Previous Analysis Sessions</h3>';
            
            sessions.forEach(session => {
                const date = new Date(session.timestamp).toLocaleString();
                const statusIcon = session.success ? '✅' : '❌';
                
                html += `
                    <div class="scan-form" style="margin-bottom: 15px; cursor: pointer;" onclick="loadSession('${session.session_id}')">
                        <div style="display: flex; justify-content: space-between; align-items: center;">
                            <div>
                                <strong>${statusIcon} ${session.filename}</strong><br>
                                <small>Session: ${session.session_id}</small><br>
                                <small>Date: ${date}</small>
                            </div>
                            <button onclick="event.stopPropagation(); loadSession('${session.session_id}')" style="margin-left: 10px;">
                                📄 View Results
                            </button>
                        </div>
                    </div>
                `;
            });
            
            historyDiv.innerHTML = html;
        }
        
        function loadSession(sessionId) {
            fetch(`/get_session/${sessionId}`)
            .then(response => response.json())
            .then(data => {
                if (data.error) {
                    alert('Error loading session: ' + data.error);
                    return;
                }
                
                // Switch to APK tab and display results
                switchTab('apk');
                document.getElementById('apkAnalysis').style.display = 'block';
                displayApkResults(data);
            })
            .catch(error => {
                alert('Error: ' + error.message);
            });
        }
        
        // Auto-load history when history tab is first clicked
        let historyLoaded = false;
        function switchTab(tabName) {
            // Hide all tab contents
            document.querySelectorAll('.tab-content').forEach(tab => {
                tab.classList.remove('active');
            });
            
            // Remove active class from all tabs
            document.querySelectorAll('.tab').forEach(tab => {
                tab.classList.remove('active');
            });
            
            // Show selected tab content
            document.getElementById(tabName + '-tab').classList.add('active');
            
            // Add active class to clicked tab
            event.target.classList.add('active');
            
            // Auto-load history if history tab is selected
            if (tabName === 'history' && !historyLoaded) {
                loadAnalysisHistory();
                historyLoaded = true;
            }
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

@app.route('/upload_apk', methods=['POST'])
def upload_apk():
    """Handle APK file upload and analysis"""
    try:
        if 'apk_file' not in request.files:
            return jsonify({'error': 'No file uploaded'}), 400
        
        file = request.files['apk_file']
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        # Secure filename
        filename = secure_filename(file.filename)
        if not filename.lower().endswith('.apk'):
            return jsonify({'error': 'Invalid file type. Only APK files allowed'}), 400
        
        # Add timestamp to filename
        timestamp = str(int(time.time()))
        filename = f"{timestamp}_{filename}"
        
        # Save uploaded file
        file_path = os.path.join(apk_analyzer.upload_dir, filename)
        file.save(file_path)
        
        # Validate APK
        validation = apk_analyzer.validate_apk(file_path)
        if not validation['is_valid']:
            os.remove(file_path)  # Clean up invalid file
            return jsonify({'error': f"Invalid APK file: {', '.join(validation['errors'])}"}), 400
        
        # Create analysis session
        session_dir = apk_analyzer.create_analysis_session(filename)
        
        # Perform basic analysis
        basic_analysis = apk_analyzer.basic_apk_analysis(file_path)
        
        # Perform JADX decompilation
        jadx_analysis = apk_analyzer.decompile_with_jadx(file_path, session_dir)
        
        # Perform APKtool analysis
        apktool_analysis = apk_analyzer.decompile_with_apktool(file_path, session_dir)
        
        # Perform security analysis with Androguard
        security_analysis = apk_analyzer.security_analysis_with_androguard(file_path)
        
        # Prepare results
        results = {
            'success': True,
            'filename': filename,
            'session_id': os.path.basename(session_dir),
            'validation': validation,
            'basic_analysis': basic_analysis,
            'jadx_analysis': jadx_analysis,
            'apktool_analysis': apktool_analysis,
            'security_analysis': security_analysis,
            'file_path': file_path,
            'session_dir': session_dir
        }
        
        # Save analysis results
        apk_analyzer.save_analysis_results(session_dir, results)
        
        return jsonify(results)
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/get_java_file/<session_id>/<path:file_path>')
def get_java_file(session_id, file_path):
    """Get content of a specific Java file from JADX output"""
    try:
        session_dir = os.path.join(apk_analyzer.analysis_dir, session_id)
        if not os.path.exists(session_dir):
            return jsonify({'error': 'Session not found'}), 404
        
        result = apk_analyzer.get_java_file_content(session_dir, file_path)
        return jsonify(result)
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/list_sessions')
def list_sessions():
    """List all analysis sessions"""
    try:
        sessions = []
        if os.path.exists(apk_analyzer.analysis_dir):
            for session_id in os.listdir(apk_analyzer.analysis_dir):
                session_path = os.path.join(apk_analyzer.analysis_dir, session_id)
                if os.path.isdir(session_path):
                    results_file = os.path.join(session_path, 'analysis_results.json')
                    if os.path.exists(results_file):
                        with open(results_file, 'r') as f:
                            data = json.load(f)
                            sessions.append({
                                'session_id': session_id,
                                'filename': data.get('filename', 'Unknown'),
                                'timestamp': datetime.datetime.fromtimestamp(os.path.getmtime(results_file)).isoformat(),
                                'success': data.get('success', False)
                            })
        
        # Sort by timestamp, newest first
        sessions.sort(key=lambda x: x['timestamp'], reverse=True)
        return jsonify({'sessions': sessions})
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/get_session/<session_id>')
def get_session(session_id):
    """Get analysis results for a specific session"""
    try:
        session_path = os.path.join(apk_analyzer.analysis_dir, session_id)
        results_file = os.path.join(session_path, 'analysis_results.json')
        
        if not os.path.exists(results_file):
            return jsonify({'error': 'Session not found'}), 404
        
        with open(results_file, 'r') as f:
            data = json.load(f)
        
        return jsonify(data)
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/health')
def health():
    """Health check endpoint"""
    return jsonify({'status': 'healthy', 'timestamp': datetime.datetime.now().isoformat()})

if __name__ == '__main__':
    print("🚀 Starting Cybersecurity Analysis Suite...")
    print("Access the web interface at: http://localhost:5000")
    app.run(host='0.0.0.0', port=5000, debug=True)