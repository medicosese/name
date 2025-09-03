#!/usr/bin/env python3
"""
APK Analyzer Module
Comprehensive APK analysis and decompilation functionality
"""

import os
import json
import zipfile
import tempfile
import shutil
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Any, Optional
import xml.etree.ElementTree as ET
from androguard.core.analysis.analysis import Analysis
from androguard.core.dex import DEX
from androguard.core.apk import APK as AndroidAPK

class APKAnalyzer:
    def __init__(self, upload_dir: str = "uploads", analysis_dir: str = "analysis"):
        self.upload_dir = upload_dir
        self.analysis_dir = analysis_dir
        self.allowed_extensions = {'.apk'}
        self.max_file_size = 100 * 1024 * 1024  # 100MB
        
        # Tool paths
        self.jadx_path = "/tmp/bin/jadx"
        self.apktool_path = "/tmp/apktool"
        
        # Create directories
        os.makedirs(self.upload_dir, exist_ok=True)
        os.makedirs(self.analysis_dir, exist_ok=True)
    
    def validate_apk(self, file_path: str) -> Dict[str, Any]:
        """Validate if the uploaded file is a valid APK"""
        validation = {
            'is_valid': False,
            'file_size': 0,
            'mime_type': '',
            'errors': []
        }
        
        try:
            # Check file size
            file_size = os.path.getsize(file_path)
            validation['file_size'] = file_size
            
            if file_size > self.max_file_size:
                validation['errors'].append(f"File too large: {file_size / 1024 / 1024:.1f}MB (max: 100MB)")
                return validation
            
            # Check file signature (APK files are ZIP archives)
            with open(file_path, 'rb') as f:
                header = f.read(4)
                if header[:2] != b'PK':  # ZIP file signature
                    validation['errors'].append("Invalid file signature - not a ZIP/APK file")
                    return validation
            
            validation['mime_type'] = 'application/vnd.android.package-archive'
            
            # Check if it's a valid ZIP file and contains APK structure
            try:
                with zipfile.ZipFile(file_path, 'r') as apk:
                    file_list = apk.namelist()
                    
                    # Check for required APK files
                    required_files = ['AndroidManifest.xml', 'classes.dex']
                    missing_files = [f for f in required_files if f not in file_list]
                    
                    if missing_files:
                        validation['errors'].append(f"Missing required APK files: {missing_files}")
                        return validation
                    
                    validation['is_valid'] = True
                    
            except zipfile.BadZipFile:
                validation['errors'].append("Invalid ZIP/APK structure")
                return validation
                
        except Exception as e:
            validation['errors'].append(f"Validation error: {str(e)}")
        
        return validation
    
    def basic_apk_analysis(self, apk_path: str) -> Dict[str, Any]:
        """Perform basic APK analysis without external tools"""
        analysis = {
            'file_info': {},
            'structure': {},
            'manifest': {},
            'certificates': {},
            'errors': []
        }
        
        try:
            with zipfile.ZipFile(apk_path, 'r') as apk:
                file_list = apk.namelist()
                
                # Basic file information
                analysis['file_info'] = {
                    'total_files': len(file_list),
                    'file_size': os.path.getsize(apk_path),
                    'compressed_size': sum(apk.getinfo(f).compress_size for f in file_list),
                }
                
                # File structure analysis
                file_types = {}
                directories = set()
                
                for file_path in file_list:
                    # Count file types
                    ext = Path(file_path).suffix.lower()
                    file_types[ext] = file_types.get(ext, 0) + 1
                    
                    # Track directories
                    dir_path = str(Path(file_path).parent)
                    if dir_path != '.':
                        directories.add(dir_path)
                
                analysis['structure'] = {
                    'file_types': file_types,
                    'directories': sorted(list(directories)),
                    'has_native_libs': any('lib/' in f for f in file_list),
                    'has_assets': any('assets/' in f for f in file_list),
                    'has_resources': 'resources.arsc' in file_list,
                    'dex_files': [f for f in file_list if f.endswith('.dex')]
                }
                
                # Extract basic manifest info (binary format - limited)
                if 'AndroidManifest.xml' in file_list:
                    manifest_info = apk.getinfo('AndroidManifest.xml')
                    analysis['manifest'] = {
                        'size': manifest_info.file_size,
                        'compressed_size': manifest_info.compress_size,
                        'is_binary': True,
                        'note': 'Binary manifest - use APKtool for readable version'
                    }
                
                # Check for certificates
                cert_files = [f for f in file_list if f.startswith('META-INF/') and f.endswith('.RSA')]
                analysis['certificates'] = {
                    'cert_files': cert_files,
                    'signed': len(cert_files) > 0
                }
                
        except Exception as e:
            analysis['errors'].append(f"Basic analysis error: {str(e)}")
        
        return analysis
    
    def create_analysis_session(self, filename: str) -> str:
        """Create a unique analysis session directory"""
        timestamp = str(int(time.time()))
        session_name = f"{timestamp}_{Path(filename).stem}"
        session_dir = os.path.join(self.analysis_dir, session_name)
        os.makedirs(session_dir, exist_ok=True)
        return session_dir
    
    def save_analysis_results(self, session_dir: str, results: Dict[str, Any]) -> str:
        """Save analysis results to JSON file"""
        results_path = os.path.join(session_dir, 'analysis_results.json')
        with open(results_path, 'w') as f:
            json.dump(results, f, indent=2, default=str)
        return results_path
    
    def get_analysis_summary(self, session_dir: str) -> Optional[Dict[str, Any]]:
        """Load analysis results from session directory"""
        results_path = os.path.join(session_dir, 'analysis_results.json')
        if os.path.exists(results_path):
            with open(results_path, 'r') as f:
                return json.load(f)
        return None
    
    def decompile_with_jadx(self, apk_path: str, output_dir: str) -> Dict[str, Any]:
        """Decompile APK using JADX"""
        jadx_results = {
            'success': False,
            'output_dir': output_dir,
            'java_files': 0,
            'resources_extracted': False,
            'errors': []
        }
        
        try:
            # Create JADX output directory
            jadx_output = os.path.join(output_dir, 'jadx_output')
            os.makedirs(jadx_output, exist_ok=True)
            
            # Run JADX decompilation
            cmd = [
                self.jadx_path,
                '-d', jadx_output,  # output directory
                '--show-bad-code',  # show bad code
                '--no-imports',     # don't add imports
                '--no-debug-info',  # don't add debug info
                '--threads-count', '2',  # limit threads
                apk_path
            ]
            
            result = subprocess.run(
                cmd, 
                capture_output=True, 
                text=True, 
                timeout=300,  # 5 minute timeout
                cwd='/tmp'
            )
            
            if result.returncode == 0:
                jadx_results['success'] = True
                jadx_results['stdout'] = result.stdout
                jadx_results['stderr'] = result.stderr
                
                # Count Java files generated
                java_count = 0
                for root, dirs, files in os.walk(jadx_output):
                    java_count += sum(1 for f in files if f.endswith('.java'))
                jadx_results['java_files'] = java_count
                
                # Check for resources
                resources_dir = os.path.join(jadx_output, 'resources')
                jadx_results['resources_extracted'] = os.path.exists(resources_dir)
                
                # Get some sample files for preview
                sample_files = []
                for root, dirs, files in os.walk(jadx_output):
                    for file in files[:10]:  # First 10 files
                        if file.endswith('.java'):
                            rel_path = os.path.relpath(os.path.join(root, file), jadx_output)
                            sample_files.append(rel_path)
                jadx_results['sample_java_files'] = sample_files
                
            else:
                jadx_results['errors'].append(f"JADX failed with return code {result.returncode}")
                jadx_results['stderr'] = result.stderr
                jadx_results['stdout'] = result.stdout
                
        except subprocess.TimeoutExpired:
            jadx_results['errors'].append("JADX decompilation timeout (5 minutes)")
        except Exception as e:
            jadx_results['errors'].append(f"JADX error: {str(e)}")
        
        return jadx_results
    
    def get_java_file_content(self, session_dir: str, file_path: str) -> Dict[str, Any]:
        """Get content of a specific Java file from JADX output"""
        try:
            jadx_output = os.path.join(session_dir, 'jadx_output')
            full_path = os.path.join(jadx_output, file_path)
            
            # Security check - ensure file is within jadx output directory
            full_path = os.path.abspath(full_path)
            jadx_output = os.path.abspath(jadx_output)
            
            if not full_path.startswith(jadx_output):
                return {'error': 'Invalid file path'}
            
            if not os.path.exists(full_path):
                return {'error': 'File not found'}
            
            with open(full_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            return {
                'success': True,
                'file_path': file_path,
                'content': content,
                'size': len(content)
            }
            
        except Exception as e:
            return {'error': str(e)}
    
    def decompile_with_apktool(self, apk_path: str, output_dir: str) -> Dict[str, Any]:
        """Decompile APK using APKtool for resources and manifest"""
        apktool_results = {
            'success': False,
            'output_dir': output_dir,
            'manifest_decoded': False,
            'resources_extracted': False,
            'smali_files': 0,
            'errors': []
        }
        
        try:
            # Create APKtool output directory
            apktool_output = os.path.join(output_dir, 'apktool_output')
            os.makedirs(apktool_output, exist_ok=True)
            
            # Run APKtool decompilation
            cmd = [
                self.apktool_path,
                'd',  # decode
                apk_path,
                '-o', apktool_output,  # output directory
                '-f',  # force overwrite
                '--frame-path', '/tmp',  # framework path
            ]
            
            # Set environment for Java
            env = os.environ.copy()
            env['PATH'] = '/tmp:' + env.get('PATH', '')
            
            result = subprocess.run(
                cmd, 
                capture_output=True, 
                text=True, 
                timeout=300,  # 5 minute timeout
                cwd='/tmp',
                env=env
            )
            
            if result.returncode == 0:
                apktool_results['success'] = True
                apktool_results['stdout'] = result.stdout
                apktool_results['stderr'] = result.stderr
                
                # Check for decoded AndroidManifest.xml
                manifest_path = os.path.join(apktool_output, 'AndroidManifest.xml')
                if os.path.exists(manifest_path):
                    apktool_results['manifest_decoded'] = True
                    # Parse manifest for basic info
                    manifest_info = self.parse_android_manifest(manifest_path)
                    apktool_results['manifest_info'] = manifest_info
                
                # Check for resources
                res_dir = os.path.join(apktool_output, 'res')
                if os.path.exists(res_dir):
                    apktool_results['resources_extracted'] = True
                    # Count resource files
                    res_count = 0
                    for root, dirs, files in os.walk(res_dir):
                        res_count += len(files)
                    apktool_results['resource_files'] = res_count
                
                # Count smali files
                smali_count = 0
                for root, dirs, files in os.walk(apktool_output):
                    smali_count += sum(1 for f in files if f.endswith('.smali'))
                apktool_results['smali_files'] = smali_count
                
                # Get directory structure
                directories = []
                for root, dirs, files in os.walk(apktool_output):
                    rel_path = os.path.relpath(root, apktool_output)
                    if rel_path != '.' and len(directories) < 20:  # Limit to first 20
                        directories.append(rel_path)
                apktool_results['directories'] = directories
                
            else:
                apktool_results['errors'].append(f"APKtool failed with return code {result.returncode}")
                apktool_results['stderr'] = result.stderr
                apktool_results['stdout'] = result.stdout
                
        except subprocess.TimeoutExpired:
            apktool_results['errors'].append("APKtool decompilation timeout (5 minutes)")
        except Exception as e:
            apktool_results['errors'].append(f"APKtool error: {str(e)}")
        
        return apktool_results
    
    def parse_android_manifest(self, manifest_path: str) -> Dict[str, Any]:
        """Parse AndroidManifest.xml file"""
        manifest_info = {
            'package_name': '',
            'version_name': '',
            'version_code': '',
            'min_sdk': '',
            'target_sdk': '',
            'permissions': [],
            'activities': [],
            'services': [],
            'receivers': [],
            'providers': [],
            'uses_features': [],
            'application_info': {}
        }
        
        try:
            tree = ET.parse(manifest_path)
            root = tree.getroot()
            
            # Basic app info
            manifest_info['package_name'] = root.get('package', '')
            manifest_info['version_name'] = root.get('{http://schemas.android.com/apk/res/android}versionName', '')
            manifest_info['version_code'] = root.get('{http://schemas.android.com/apk/res/android}versionCode', '')
            
            # SDK versions
            uses_sdk = root.find('uses-sdk')
            if uses_sdk is not None:
                manifest_info['min_sdk'] = uses_sdk.get('{http://schemas.android.com/apk/res/android}minSdkVersion', '')
                manifest_info['target_sdk'] = uses_sdk.get('{http://schemas.android.com/apk/res/android}targetSdkVersion', '')
            
            # Permissions
            for permission in root.findall('uses-permission'):
                name = permission.get('{http://schemas.android.com/apk/res/android}name', '')
                if name:
                    manifest_info['permissions'].append(name)
            
            # Features
            for feature in root.findall('uses-feature'):
                name = feature.get('{http://schemas.android.com/apk/res/android}name', '')
                required = feature.get('{http://schemas.android.com/apk/res/android}required', 'true')
                if name:
                    manifest_info['uses_features'].append({'name': name, 'required': required})
            
            # Application components
            application = root.find('application')
            if application is not None:
                # Application info
                manifest_info['application_info'] = {
                    'label': application.get('{http://schemas.android.com/apk/res/android}label', ''),
                    'icon': application.get('{http://schemas.android.com/apk/res/android}icon', ''),
                    'theme': application.get('{http://schemas.android.com/apk/res/android}theme', ''),
                    'debuggable': application.get('{http://schemas.android.com/apk/res/android}debuggable', 'false'),
                    'allowBackup': application.get('{http://schemas.android.com/apk/res/android}allowBackup', 'true'),
                }
                
                # Activities
                for activity in application.findall('activity'):
                    name = activity.get('{http://schemas.android.com/apk/res/android}name', '')
                    exported = activity.get('{http://schemas.android.com/apk/res/android}exported', 'false')
                    if name:
                        manifest_info['activities'].append({'name': name, 'exported': exported})
                
                # Services
                for service in application.findall('service'):
                    name = service.get('{http://schemas.android.com/apk/res/android}name', '')
                    exported = service.get('{http://schemas.android.com/apk/res/android}exported', 'false')
                    if name:
                        manifest_info['services'].append({'name': name, 'exported': exported})
                
                # Receivers
                for receiver in application.findall('receiver'):
                    name = receiver.get('{http://schemas.android.com/apk/res/android}name', '')
                    exported = receiver.get('{http://schemas.android.com/apk/res/android}exported', 'false')
                    if name:
                        manifest_info['receivers'].append({'name': name, 'exported': exported})
                
                # Providers
                for provider in application.findall('provider'):
                    name = provider.get('{http://schemas.android.com/apk/res/android}name', '')
                    exported = provider.get('{http://schemas.android.com/apk/res/android}exported', 'false')
                    if name:
                        manifest_info['providers'].append({'name': name, 'exported': exported})
        
        except Exception as e:
            manifest_info['parse_error'] = str(e)
        
        return manifest_info
    
    def security_analysis_with_androguard(self, apk_path: str) -> Dict[str, Any]:
        """Perform advanced security analysis using Androguard"""
        security_results = {
            'success': False,
            'vulnerabilities': [],
            'api_calls': [],
            'suspicious_strings': [],
            'crypto_usage': [],
            'network_calls': [],
            'permissions_analysis': {},
            'code_complexity': {},
            'errors': []
        }
        
        try:
            # Configure Androguard (no special logging setup needed)
            
            # Load APK with Androguard
            apk = AndroidAPK(apk_path)
            
            # Get DEX files for analysis
            dex_files = []
            for dex in apk.get_dex():
                dx = Analysis()
                dx.add(dex)
                dx.create_xref()
                dex_files.append((dex, dx))
            
            security_results['success'] = True
            
            # 1. Analyze permissions
            permissions = apk.get_permissions()
            dangerous_perms = [
                'android.permission.CAMERA',
                'android.permission.RECORD_AUDIO', 
                'android.permission.ACCESS_FINE_LOCATION',
                'android.permission.ACCESS_COARSE_LOCATION',
                'android.permission.READ_CONTACTS',
                'android.permission.WRITE_CONTACTS',
                'android.permission.SEND_SMS',
                'android.permission.RECEIVE_SMS',
                'android.permission.READ_SMS',
                'android.permission.CALL_PHONE',
                'android.permission.READ_PHONE_STATE',
                'android.permission.WRITE_EXTERNAL_STORAGE',
                'android.permission.READ_EXTERNAL_STORAGE',
                'android.permission.INTERNET',
                'android.permission.ACCESS_NETWORK_STATE',
                'android.permission.WAKE_LOCK',
                'android.permission.SYSTEM_ALERT_WINDOW',
                'android.permission.WRITE_SETTINGS'
            ]
            
            perm_analysis = {
                'total_permissions': len(permissions),
                'dangerous_permissions': [p for p in permissions if p in dangerous_perms],
                'custom_permissions': [p for p in permissions if not p.startswith('android.permission.')],
                'risk_score': 0
            }
            
            # Calculate basic risk score
            perm_analysis['risk_score'] = len(perm_analysis['dangerous_permissions']) * 2 + len(perm_analysis['custom_permissions'])
            security_results['permissions_analysis'] = perm_analysis
            
            # 2. Look for suspicious API calls and patterns
            suspicious_apis = [
                'Ljava/lang/Runtime;->exec',
                'Ljava/lang/ProcessBuilder;-><init>',
                'Landroid/content/Context;->openFileOutput',
                'Ljava/net/URL;-><init>',
                'Ljava/net/HttpURLConnection;->',
                'Ljavax/net/ssl/HttpsURLConnection;->',
                'Ljava/security/MessageDigest;->getInstance',
                'Ljavax/crypto/Cipher;->getInstance',
                'Landroid/telephony/SmsManager;->sendTextMessage',
                'Landroid/location/LocationManager;->',
                'Landroid/hardware/Camera;->',
                'Landroid/media/MediaRecorder;->'
            ]
            
            api_findings = []
            network_findings = []
            crypto_findings = []
            
            for dex, dx in dex_files:
                for cls in dex.get_classes():
                    for method in cls.get_methods():
                        method_analysis = dx.get_method_analysis(method)
                        if method_analysis:
                            # Check for suspicious API calls
                            for api in suspicious_apis:
                                if api in str(method.get_code()):
                                    api_findings.append({
                                        'class': cls.get_name(),
                                        'method': method.get_name(),
                                        'api': api,
                                        'category': self._categorize_api(api)
                                    })
            
            security_results['api_calls'] = api_findings[:50]  # Limit to 50 findings
            security_results['network_calls'] = [f for f in api_findings if f['category'] == 'network'][:20]
            security_results['crypto_usage'] = [f for f in api_findings if f['category'] == 'crypto'][:20]
            
            # 3. Look for suspicious strings
            suspicious_patterns = [
                'http://',
                'https://',
                'ftp://',
                'tcp://',
                'udp://',
                'password',
                'secret',
                'key',
                'token',
                'api_key',
                'auth',
                'login',
                'admin',
                'root',
                'su',
                'shell',
                'exec',
                'cmd',
                '.so',
                'native',
                'jni'
            ]
            
            suspicious_strings = []
            for dex, dx in dex_files:
                strings = dex.get_strings()
                for s in strings:
                    s_lower = s.lower()
                    for pattern in suspicious_patterns:
                        if pattern in s_lower and len(s) > 3:
                            suspicious_strings.append({
                                'string': s[:100],  # Truncate long strings
                                'pattern': pattern,
                                'category': self._categorize_string(pattern)
                            })
                            break
            
            security_results['suspicious_strings'] = suspicious_strings[:100]  # Limit to 100
            
            # 4. Check for potential vulnerabilities
            vulnerabilities = []
            
            # Check for debugging enabled
            if apk.is_debuggable():
                vulnerabilities.append({
                    'type': 'Debug Mode Enabled',
                    'severity': 'Medium',
                    'description': 'Application has debugging enabled, which could expose sensitive information'
                })
            
            # Check for backup allowed
            if apk.get_allow_backup():
                vulnerabilities.append({
                    'type': 'Backup Allowed',
                    'severity': 'Low',
                    'description': 'Application allows backup, which could expose data'
                })
            
            # Check for exported components without protection
            manifest = apk.get_android_manifest_xml()
            if manifest:
                # This is a simplified check - in real security analysis you'd do more thorough parsing
                manifest_str = str(manifest)
                if 'exported="true"' in manifest_str:
                    vulnerabilities.append({
                        'type': 'Exported Components',
                        'severity': 'Medium',
                        'description': 'Application has exported components that might be accessible to other apps'
                    })
            
            security_results['vulnerabilities'] = vulnerabilities
            
            # 5. Code complexity analysis
            total_methods = 0
            total_classes = 0
            for dex, dx in dex_files:
                total_classes += len(dex.get_classes())
                for cls in dex.get_classes():
                    total_methods += len(cls.get_methods())
            
            security_results['code_complexity'] = {
                'total_classes': total_classes,
                'total_methods': total_methods,
                'dex_files': len(dex_files),
                'complexity_score': min(100, (total_methods // 100) * 10)  # Simple complexity metric
            }
            
        except Exception as e:
            security_results['errors'].append(f"Androguard analysis error: {str(e)}")
        
        return security_results
    
    def _categorize_api(self, api: str) -> str:
        """Categorize API call by type"""
        if any(x in api for x in ['Runtime', 'ProcessBuilder', 'exec']):
            return 'execution'
        elif any(x in api for x in ['URL', 'Http', 'Connection']):
            return 'network'
        elif any(x in api for x in ['Cipher', 'MessageDigest', 'crypto']):
            return 'crypto'
        elif any(x in api for x in ['Sms', 'telephony']):
            return 'sms'
        elif any(x in api for x in ['Location', 'GPS']):
            return 'location'
        elif any(x in api for x in ['Camera', 'MediaRecorder']):
            return 'media'
        else:
            return 'other'
    
    def _categorize_string(self, pattern: str) -> str:
        """Categorize suspicious string by type"""
        if pattern in ['http://', 'https://', 'ftp://', 'tcp://', 'udp://']:
            return 'url'
        elif pattern in ['password', 'secret', 'key', 'token', 'api_key', 'auth']:
            return 'credential'
        elif pattern in ['su', 'root', 'shell', 'exec', 'cmd']:
            return 'privilege'
        elif pattern in ['.so', 'native', 'jni']:
            return 'native'
        else:
            return 'other'

def main():
    """Test the APK analyzer"""
    analyzer = APKAnalyzer()
    print("APK Analyzer initialized successfully")
    print(f"Upload directory: {analyzer.upload_dir}")
    print(f"Analysis directory: {analyzer.analysis_dir}")

if __name__ == "__main__":
    main()