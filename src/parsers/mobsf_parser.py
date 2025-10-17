#!/usr/bin/env python3
"""
MobSF Results Parser
Parses MobSF JSON results and extracts security findings
"""

import os
import json
import argparse
from typing import Dict, List, Any
from pathlib import Path

class MobSFParser:
    def __init__(self):
        self.severity_mapping = {
            'high': 'High',
            'medium': 'Medium', 
            'low': 'Low',
            'info': 'Info',
            'warning': 'Medium',
            'error': 'High'
        }

    def parse_android_results(self, results: Dict) -> List[Dict]:
        """Parse Android APK scan results"""
        findings = []
        
        # Parse static analysis findings
        if 'findings' in results:
            for category, issues in results['findings'].items():
                if isinstance(issues, dict):
                    for issue_id, issue_data in issues.items():
                        finding = {
                            'id': issue_id,
                            'title': issue_data.get('title', issue_id),
                            'description': issue_data.get('description', ''),
                            'severity': self._normalize_severity(issue_data.get('severity', 'medium')),
                            'category': category,
                            'type': 'static_analysis',
                            'file_path': issue_data.get('path', ''),
                            'line_number': issue_data.get('line', 0),
                            'cwe': issue_data.get('cwe', []),
                            'owasp': issue_data.get('owasp', []),
                            'recommendation': issue_data.get('recommendation', '')
                        }
                        findings.append(finding)
        
        # Parse permissions analysis
        if 'permissions' in results:
            permissions = results['permissions']
            dangerous_perms = permissions.get('dangerous', [])
            
            for perm in dangerous_perms:
                finding = {
                    'id': f"perm_{perm['name']}",
                    'title': f"Dangerous Permission: {perm['name']}",
                    'description': perm.get('description', f"App requests dangerous permission: {perm['name']}"),
                    'severity': 'Medium',
                    'category': 'permissions',
                    'type': 'permission_analysis',
                    'permission': perm['name'],
                    'reason': perm.get('reason', ''),
                    'recommendation': 'Review if this permission is necessary for app functionality'
                }
                findings.append(finding)
        
        # Parse certificate analysis
        if 'certificate_analysis' in results:
            cert_analysis = results['certificate_analysis']
            
            for issue in cert_analysis.get('certificate_findings', []):
                finding = {
                    'id': f"cert_{issue.get('id', 'unknown')}",
                    'title': issue.get('title', 'Certificate Issue'),
                    'description': issue.get('description', ''),
                    'severity': self._normalize_severity(issue.get('severity', 'medium')),
                    'category': 'certificate',
                    'type': 'certificate_analysis',
                    'recommendation': issue.get('recommendation', '')
                }
                findings.append(finding)
        
        return findings

    def parse_ios_results(self, results: Dict) -> List[Dict]:
        """Parse iOS IPA scan results"""
        findings = []
        
        # Parse binary analysis
        if 'binary_analysis' in results:
            binary_analysis = results['binary_analysis']
            
            for check_name, check_result in binary_analysis.items():
                if isinstance(check_result, dict) and check_result.get('status') == 'failed':
                    finding = {
                        'id': f"binary_{check_name}",
                        'title': check_result.get('title', check_name),
                        'description': check_result.get('description', ''),
                        'severity': self._normalize_severity(check_result.get('severity', 'medium')),
                        'category': 'binary_analysis',
                        'type': 'binary_analysis',
                        'recommendation': check_result.get('recommendation', '')
                    }
                    findings.append(finding)
        
        # Parse plist analysis
        if 'plist_analysis' in results:
            plist_analysis = results['plist_analysis']
            
            for issue in plist_analysis.get('issues', []):
                finding = {
                    'id': f"plist_{issue.get('id', 'unknown')}",
                    'title': issue.get('title', 'Plist Configuration Issue'),
                    'description': issue.get('description', ''),
                    'severity': self._normalize_severity(issue.get('severity', 'medium')),
                    'category': 'configuration',
                    'type': 'plist_analysis',
                    'recommendation': issue.get('recommendation', '')
                }
                findings.append(finding)
        
        return findings

    def _normalize_severity(self, severity: str) -> str:
        """Normalize severity levels"""
        return self.severity_mapping.get(severity.lower(), 'Medium')

    def parse_scan_results(self, results_file: str) -> Dict:
        """Parse MobSF scan results file"""
        with open(results_file, 'r') as f:
            results = json.load(f)
        
        # Determine app type
        app_type = results.get('app_type', '').lower()
        
        if app_type == 'android' or 'apk' in results_file.lower():
            findings = self.parse_android_results(results)
        elif app_type == 'ios' or 'ipa' in results_file.lower():
            findings = self.parse_ios_results(results)
        else:
            # Generic parsing
            findings = self._parse_generic_results(results)
        
        # Extract metadata
        metadata = {
            'app_name': results.get('app_name', 'Unknown'),
            'package_name': results.get('package_name', ''),
            'version': results.get('version_name', ''),
            'app_type': app_type,
            'scan_date': results.get('timestamp', ''),
            'file_hash': results.get('md5', ''),
            'total_findings': len(findings)
        }
        
        # Categorize findings by severity
        severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Info': 0}
        for finding in findings:
            severity = finding.get('severity', 'Medium')
            if severity in severity_counts:
                severity_counts[severity] += 1
        
        return {
            'metadata': metadata,
            'findings': findings,
            'severity_summary': severity_counts,
            'raw_results': results
        }

    def _parse_generic_results(self, results: Dict) -> List[Dict]:
        """Generic parser for unknown result formats"""
        findings = []
        
        # Try to extract common fields
        if 'security_score' in results and results['security_score'] < 50:
            finding = {
                'id': 'low_security_score',
                'title': 'Low Security Score',
                'description': f"App has a low security score: {results['security_score']}/100",
                'severity': 'High',
                'category': 'overall_security',
                'type': 'security_assessment'
            }
            findings.append(finding)
        
        return findings

def main():
    parser = argparse.ArgumentParser(description='Parse MobSF scan results')
    parser.add_argument('--input-dir', required=True, help='Directory containing MobSF JSON results')
    parser.add_argument('--output', required=True, help='Output file for parsed results')
    
    args = parser.parse_args()
    
    mobsf_parser = MobSFParser()
    all_parsed_results = []
    
    # Find all JSON result files
    input_path = Path(args.input_dir)
    json_files = list(input_path.glob('mobsf_results_*.json'))
    
    if not json_files:
        print("No MobSF result files found")
        return
    
    # Parse each result file
    for json_file in json_files:
        print(f"Parsing: {json_file}")
        try:
            parsed_result = mobsf_parser.parse_scan_results(str(json_file))
            parsed_result['source_file'] = str(json_file)
            all_parsed_results.append(parsed_result)
            
            print(f"✅ Parsed {len(parsed_result['findings'])} findings from {json_file.name}")
            
        except Exception as e:
            print(f"❌ Error parsing {json_file}: {str(e)}")
            continue
    
    # Save consolidated results
    output_data = {
        'scan_summary': {
            'total_apps': len(all_parsed_results),
            'total_findings': sum(len(result['findings']) for result in all_parsed_results),
            'apps_scanned': [result['metadata']['app_name'] for result in all_parsed_results]
        },
        'results': all_parsed_results
    }
    
    with open(args.output, 'w') as f:
        json.dump(output_data, f, indent=2)
    
    print(f"\n🎉 Parsing completed! Results saved to: {args.output}")
    print(f"📊 Total findings: {output_data['scan_summary']['total_findings']}")

if __name__ == '__main__':
    main()