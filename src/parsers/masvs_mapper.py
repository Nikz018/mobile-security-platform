#!/usr/bin/env python3
"""
OWASP MASVS Mapper
Maps security findings to OWASP Mobile Application Security Verification Standard (MASVS)
"""

import json
import argparse
from typing import Dict, List, Any

class MASVSMapper:
    def __init__(self):
        # OWASP MASVS v2.0 Categories and Requirements
        self.masvs_categories = {
            'MASVS-STORAGE': {
                'name': 'Storage',
                'description': 'Secure storage of sensitive data',
                'requirements': {
                    'MASVS-STORAGE-1': 'The app securely stores sensitive data',
                    'MASVS-STORAGE-2': 'The app prevents leakage of sensitive data'
                }
            },
            'MASVS-CRYPTO': {
                'name': 'Cryptography', 
                'description': 'Cryptographic controls',
                'requirements': {
                    'MASVS-CRYPTO-1': 'The app employs current strong cryptography',
                    'MASVS-CRYPTO-2': 'The app performs key management according to industry best practices'
                }
            },
            'MASVS-AUTH': {
                'name': 'Authentication and Session Management',
                'description': 'Authentication and session management controls',
                'requirements': {
                    'MASVS-AUTH-1': 'The app uses secure authentication and authorization protocols',
                    'MASVS-AUTH-2': 'The app performs local authentication securely',
                    'MASVS-AUTH-3': 'The app secures sensitive operations with additional authentication'
                }
            },
            'MASVS-NETWORK': {
                'name': 'Network Communication',
                'description': 'Network security controls',
                'requirements': {
                    'MASVS-NETWORK-1': 'The app secures all network traffic',
                    'MASVS-NETWORK-2': 'The app performs identity pinning for remote endpoints'
                }
            },
            'MASVS-PLATFORM': {
                'name': 'Platform Interaction',
                'description': 'Platform integration security',
                'requirements': {
                    'MASVS-PLATFORM-1': 'The app uses IPC mechanisms securely',
                    'MASVS-PLATFORM-2': 'The app uses WebViews securely',
                    'MASVS-PLATFORM-3': 'The app uses the user interface securely'
                }
            },
            'MASVS-CODE': {
                'name': 'Code Quality',
                'description': 'Code quality and build configuration',
                'requirements': {
                    'MASVS-CODE-1': 'The app requires an up-to-date platform version',
                    'MASVS-CODE-2': 'The app has a mechanism to enforce updates',
                    'MASVS-CODE-3': 'The app only uses software components without known vulnerabilities',
                    'MASVS-CODE-4': 'The app validates and sanitizes all untrusted inputs'
                }
            },
            'MASVS-RESILIENCE': {
                'name': 'Resilience Against Reverse Engineering',
                'description': 'Anti-tampering and reverse engineering protection',
                'requirements': {
                    'MASVS-RESILIENCE-1': 'The app validates the integrity of the platform',
                    'MASVS-RESILIENCE-2': 'The app implements anti-tampering mechanisms',
                    'MASVS-RESILIENCE-3': 'The app implements anti-static analysis mechanisms',
                    'MASVS-RESILIENCE-4': 'The app implements anti-dynamic analysis mechanisms'
                }
            }
        }
        
        # Mapping rules from finding categories to MASVS requirements
        self.mapping_rules = {
            # Storage related
            'storage': ['MASVS-STORAGE-1', 'MASVS-STORAGE-2'],
            'database': ['MASVS-STORAGE-1'],
            'file_system': ['MASVS-STORAGE-1'],
            'shared_preferences': ['MASVS-STORAGE-1'],
            'keychain': ['MASVS-STORAGE-1'],
            
            # Cryptography
            'crypto': ['MASVS-CRYPTO-1', 'MASVS-CRYPTO-2'],
            'encryption': ['MASVS-CRYPTO-1'],
            'certificate': ['MASVS-CRYPTO-1', 'MASVS-NETWORK-2'],
            'ssl': ['MASVS-NETWORK-1', 'MASVS-CRYPTO-1'],
            'tls': ['MASVS-NETWORK-1', 'MASVS-CRYPTO-1'],
            
            # Authentication
            'authentication': ['MASVS-AUTH-1', 'MASVS-AUTH-2'],
            'session': ['MASVS-AUTH-1'],
            'biometric': ['MASVS-AUTH-2'],
            'login': ['MASVS-AUTH-1'],
            
            # Network
            'network': ['MASVS-NETWORK-1'],
            'http': ['MASVS-NETWORK-1'],
            'api': ['MASVS-NETWORK-1'],
            'url': ['MASVS-NETWORK-1'],
            
            # Platform
            'permissions': ['MASVS-PLATFORM-1'],
            'intent': ['MASVS-PLATFORM-1'],
            'webview': ['MASVS-PLATFORM-2'],
            'deeplink': ['MASVS-PLATFORM-1'],
            'broadcast': ['MASVS-PLATFORM-1'],
            
            # Code Quality
            'code_quality': ['MASVS-CODE-4'],
            'input_validation': ['MASVS-CODE-4'],
            'injection': ['MASVS-CODE-4'],
            'xss': ['MASVS-CODE-4'],
            'sql_injection': ['MASVS-CODE-4'],
            
            # Binary/Resilience
            'binary_analysis': ['MASVS-RESILIENCE-1', 'MASVS-RESILIENCE-2'],
            'obfuscation': ['MASVS-RESILIENCE-3'],
            'anti_debug': ['MASVS-RESILIENCE-4'],
            'root_detection': ['MASVS-RESILIENCE-1']
        }

    def map_finding_to_masvs(self, finding: Dict) -> List[str]:
        """Map a single finding to MASVS requirements"""
        masvs_requirements = set()
        
        # Check category mapping
        category = finding.get('category', '').lower()
        if category in self.mapping_rules:
            masvs_requirements.update(self.mapping_rules[category])
        
        # Check title and description for keywords
        text_content = f"{finding.get('title', '')} {finding.get('description', '')}".lower()
        
        for keyword, requirements in self.mapping_rules.items():
            if keyword in text_content:
                masvs_requirements.update(requirements)
        
        # Special mappings based on severity and type
        severity = finding.get('severity', '').lower()
        finding_type = finding.get('type', '').lower()
        
        if severity in ['critical', 'high'] and 'crypto' in text_content:
            masvs_requirements.add('MASVS-CRYPTO-1')
        
        if 'permission' in finding_type:
            masvs_requirements.add('MASVS-PLATFORM-1')
        
        return list(masvs_requirements)

    def calculate_compliance_score(self, findings: List[Dict]) -> Dict:
        """Calculate OWASP MASVS compliance score"""
        requirement_violations = {}
        
        # Count violations per MASVS requirement
        for finding in findings:
            masvs_reqs = finding.get('masvs_requirements', [])
            for req in masvs_reqs:
                if req not in requirement_violations:
                    requirement_violations[req] = []
                requirement_violations[req].append(finding)
        
        # Calculate compliance per category
        category_compliance = {}
        total_requirements = 0
        compliant_requirements = 0
        
        for category_id, category_info in self.masvs_categories.items():
            category_reqs = list(category_info['requirements'].keys())
            total_requirements += len(category_reqs)
            
            violated_reqs = [req for req in category_reqs if req in requirement_violations]
            compliant_reqs = len(category_reqs) - len(violated_reqs)
            compliant_requirements += compliant_reqs
            
            compliance_percentage = (compliant_reqs / len(category_reqs)) * 100
            
            category_compliance[category_id] = {
                'name': category_info['name'],
                'total_requirements': len(category_reqs),
                'compliant_requirements': compliant_reqs,
                'violated_requirements': len(violated_reqs),
                'compliance_percentage': round(compliance_percentage, 2),
                'violations': {req: len(requirement_violations[req]) for req in violated_reqs}
            }
        
        overall_compliance = (compliant_requirements / total_requirements) * 100
        
        return {
            'overall_compliance_percentage': round(overall_compliance, 2),
            'total_requirements': total_requirements,
            'compliant_requirements': compliant_requirements,
            'violated_requirements': total_requirements - compliant_requirements,
            'category_compliance': category_compliance,
            'requirement_violations': requirement_violations
        }

    def map_results(self, parsed_results: Dict) -> Dict:
        """Map parsed results to OWASP MASVS"""
        mapped_results = []
        
        for app_result in parsed_results.get('results', []):
            findings = app_result.get('findings', [])
            
            # Map each finding to MASVS requirements
            for finding in findings:
                masvs_reqs = self.map_finding_to_masvs(finding)
                finding['masvs_requirements'] = masvs_reqs
                
                # Add MASVS context
                finding['masvs_context'] = []
                for req in masvs_reqs:
                    for category_id, category_info in self.masvs_categories.items():
                        if req in category_info['requirements']:
                            finding['masvs_context'].append({
                                'requirement_id': req,
                                'requirement_name': category_info['requirements'][req],
                                'category': category_info['name'],
                                'category_id': category_id
                            })
            
            # Calculate compliance score
            compliance_score = self.calculate_compliance_score(findings)
            
            mapped_result = {
                'metadata': app_result.get('metadata', {}),
                'findings': findings,
                'masvs_compliance': compliance_score,
                'severity_summary': app_result.get('severity_summary', {}),
                'source_file': app_result.get('source_file', '')
            }
            
            mapped_results.append(mapped_result)
        
        # Calculate overall compliance across all apps
        all_findings = []
        for result in mapped_results:
            all_findings.extend(result['findings'])
        
        overall_compliance = self.calculate_compliance_score(all_findings)
        
        return {
            'masvs_version': '2.0',
            'scan_summary': parsed_results.get('scan_summary', {}),
            'overall_masvs_compliance': overall_compliance,
            'results': mapped_results,
            'masvs_categories': self.masvs_categories
        }

def main():
    parser = argparse.ArgumentParser(description='Map findings to OWASP MASVS')
    parser.add_argument('--input', required=True, help='Input parsed results JSON file')
    parser.add_argument('--output', required=True, help='Output MASVS mapped results JSON file')
    
    args = parser.parse_args()
    
    # Load parsed results
    with open(args.input, 'r') as f:
        parsed_results = json.load(f)
    
    # Map to MASVS
    mapper = MASVSMapper()
    masvs_mapped = mapper.map_results(parsed_results)
    
    # Save results
    with open(args.output, 'w') as f:
        json.dump(masvs_mapped, f, indent=2)
    
    # Print summary
    overall_compliance = masvs_mapped['overall_masvs_compliance']
    print(f"\n🎉 MASVS mapping completed!")
    print(f"📊 Overall OWASP MASVS Compliance: {overall_compliance['overall_compliance_percentage']:.1f}%")
    print(f"✅ Compliant Requirements: {overall_compliance['compliant_requirements']}/{overall_compliance['total_requirements']}")
    
    print(f"\n📋 Category Compliance:")
    for category_id, compliance in overall_compliance['category_compliance'].items():
        print(f"  {compliance['name']}: {compliance['compliance_percentage']:.1f}%")
    
    print(f"\n💾 Results saved to: {args.output}")

if __name__ == '__main__':
    main()