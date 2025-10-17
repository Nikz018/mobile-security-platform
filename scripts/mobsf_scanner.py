#!/usr/bin/env python3
"""
MobSF Scanner Script
Automates mobile app security scanning using MobSF API
"""

import os
import sys
import json
import time
import argparse
import requests
from pathlib import Path
from typing import Dict, List, Optional

class MobSFScanner:
    def __init__(self, mobsf_url: str = "http://localhost:8000", api_key: Optional[str] = None):
        self.mobsf_url = mobsf_url.rstrip('/')
        self.api_key = api_key or os.getenv('MOBSF_API_KEY', '')
        self.session = requests.Session()
        
        if self.api_key:
            self.session.headers.update({'Authorization': self.api_key})

    def upload_file(self, file_path: str) -> Dict:
        """Upload mobile app file to MobSF"""
        print(f"Uploading {file_path} to MobSF...")
        
        with open(file_path, 'rb') as f:
            files = {'file': (os.path.basename(file_path), f, 'application/octet-stream')}
            response = self.session.post(f"{self.mobsf_url}/api/v1/upload", files=files)
        
        if response.status_code == 200:
            result = response.json()
            print(f"Upload successful. Hash: {result.get('hash', 'N/A')}")
            return result
        else:
            raise Exception(f"Upload failed: {response.status_code} - {response.text}")

    def start_scan(self, file_hash: str, scan_type: str) -> Dict:
        """Start security scan for uploaded file"""
        print(f"Starting {scan_type} scan for hash: {file_hash}")
        
        data = {
            'hash': file_hash,
            'scan_type': scan_type
        }
        
        response = self.session.post(f"{self.mobsf_url}/api/v1/scan", data=data)
        
        if response.status_code == 200:
            print("Scan started successfully")
            return response.json()
        else:
            raise Exception(f"Scan failed: {response.status_code} - {response.text}")

    def get_scan_results(self, file_hash: str) -> Dict:
        """Get scan results in JSON format"""
        print(f"Retrieving scan results for hash: {file_hash}")
        
        params = {'hash': file_hash}
        response = self.session.get(f"{self.mobsf_url}/api/v1/report_json", params=params)
        
        if response.status_code == 200:
            print("Scan results retrieved successfully")
            return response.json()
        else:
            raise Exception(f"Failed to get results: {response.status_code} - {response.text}")

    def download_pdf_report(self, file_hash: str, output_path: str) -> str:
        """Download PDF report"""
        print(f"Downloading PDF report for hash: {file_hash}")
        
        params = {'hash': file_hash}
        response = self.session.get(f"{self.mobsf_url}/api/v1/download_pdf", params=params)
        
        if response.status_code == 200:
            pdf_path = os.path.join(output_path, f"mobsf_report_{file_hash}.pdf")
            with open(pdf_path, 'wb') as f:
                f.write(response.content)
            print(f"PDF report saved to: {pdf_path}")
            return pdf_path
        else:
            raise Exception(f"Failed to download PDF: {response.status_code} - {response.text}")

    def scan_file(self, file_path: str, output_dir: str) -> Dict:
        """Complete scan workflow for a single file"""
        file_ext = Path(file_path).suffix.lower()
        
        # Determine scan type based on file extension
        if file_ext == '.apk':
            scan_type = 'apk'
        elif file_ext == '.ipa':
            scan_type = 'ipa'
        else:
            raise ValueError(f"Unsupported file type: {file_ext}")

        # Upload file
        upload_result = self.upload_file(file_path)
        file_hash = upload_result['hash']
        
        # Start scan
        self.start_scan(file_hash, scan_type)
        
        # Wait for scan to complete (polling)
        max_attempts = 60  # 10 minutes max
        for attempt in range(max_attempts):
            try:
                results = self.get_scan_results(file_hash)
                break
            except Exception as e:
                if attempt < max_attempts - 1:
                    print(f"Scan not ready, waiting... (attempt {attempt + 1}/{max_attempts})")
                    time.sleep(10)
                else:
                    raise Exception(f"Scan timeout after {max_attempts} attempts")
        
        # Save JSON results
        os.makedirs(output_dir, exist_ok=True)
        json_path = os.path.join(output_dir, f"mobsf_results_{file_hash}.json")
        with open(json_path, 'w') as f:
            json.dump(results, f, indent=2)
        
        # Download PDF report
        pdf_path = self.download_pdf_report(file_hash, output_dir)
        
        return {
            'file_path': file_path,
            'file_hash': file_hash,
            'scan_type': scan_type,
            'json_results': json_path,
            'pdf_report': pdf_path,
            'results': results
        }

def main():
    parser = argparse.ArgumentParser(description='MobSF Security Scanner')
    parser.add_argument('--input-file', required=True, help='File containing list of app files to scan')
    parser.add_argument('--output-dir', required=True, help='Output directory for scan results')
    parser.add_argument('--mobsf-url', default='http://localhost:8000', help='MobSF server URL')
    
    args = parser.parse_args()
    
    # Initialize scanner
    scanner = MobSFScanner(args.mobsf_url)
    
    # Read app files list
    with open(args.input_file, 'r') as f:
        app_files = [line.strip() for line in f if line.strip()]
    
    if not app_files:
        print("No app files found to scan")
        sys.exit(1)
    
    # Scan each file
    all_results = []
    for app_file in app_files:
        if os.path.exists(app_file):
            try:
                print(f"\n{'='*50}")
                print(f"Scanning: {app_file}")
                print(f"{'='*50}")
                
                result = scanner.scan_file(app_file, args.output_dir)
                all_results.append(result)
                
                print(f"✅ Scan completed for {app_file}")
                
            except Exception as e:
                print(f"❌ Scan failed for {app_file}: {str(e)}")
                continue
        else:
            print(f"⚠️  File not found: {app_file}")
    
    # Save summary
    summary_path = os.path.join(args.output_dir, 'scan_summary.json')
    with open(summary_path, 'w') as f:
        json.dump({
            'total_files': len(app_files),
            'successful_scans': len(all_results),
            'results': all_results
        }, f, indent=2)
    
    print(f"\n🎉 Scan completed! Results saved to: {args.output_dir}")
    print(f"📊 Summary: {len(all_results)}/{len(app_files)} files scanned successfully")

if __name__ == '__main__':
    main()