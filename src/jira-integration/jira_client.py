#!/usr/bin/env python3
"""
Jira Integration Client
Creates Jira issues from security findings and uploads attachments
"""

import os
import json
import argparse
import requests
from typing import Dict, List, Any, Optional
from pathlib import Path
import base64

class JiraClient:
    def __init__(self, jira_url: str, username: str, api_token: str, project_key: str):
        self.jira_url = jira_url.rstrip('/')
        self.username = username
        self.api_token = api_token
        self.project_key = project_key
        
        # Setup authentication
        auth_string = f"{username}:{api_token}"
        auth_bytes = auth_string.encode('ascii')
        auth_b64 = base64.b64encode(auth_bytes).decode('ascii')
        
        self.headers = {
            'Authorization': f'Basic {auth_b64}',
            'Content-Type': 'application/json',
            'Accept': 'application/json'
        }

    def create_issue(self, issue_data: Dict) -> Optional[str]:
        """Create a Jira issue and return issue key"""
        url = f"{self.jira_url}/rest/api/3/issue"
        
        try:
            response = requests.post(url, headers=self.headers, json=issue_data)
            
            if response.status_code == 201:
                result = response.json()
                issue_key = result['key']
                print(f"✅ Created Jira issue: {issue_key}")
                return issue_key
            else:
                print(f"❌ Failed to create issue: {response.status_code} - {response.text}")
                return None
                
        except Exception as e:
            print(f"❌ Error creating issue: {str(e)}")
            return None

    def upload_attachment(self, issue_key: str, file_path: str) -> bool:
        """Upload attachment to Jira issue"""
        url = f"{self.jira_url}/rest/api/3/issue/{issue_key}/attachments"
        
        # Remove Content-Type for file upload
        headers = {
            'Authorization': self.headers['Authorization'],
            'X-Atlassian-Token': 'no-check'
        }
        
        try:
            with open(file_path, 'rb') as f:
                files = {'file': (os.path.basename(file_path), f)}
                response = requests.post(url, headers=headers, files=files)
            
            if response.status_code == 200:
                print(f"✅ Uploaded attachment: {os.path.basename(file_path)}")
                return True
            else:
                print(f"❌ Failed to upload attachment: {response.status_code} - {response.text}")
                return False
                
        except Exception as e:
            print(f"❌ Error uploading attachment: {str(e)}")
            return False

    def get_issue_types(self) -> List[Dict]:
        """Get available issue types for the project"""
        url = f"{self.jira_url}/rest/api/3/issue/createmeta"
        params = {'projectKeys': self.project_key, 'expand': 'projects.issuetypes'}
        
        try:
            response = requests.get(url, headers=self.headers, params=params)
            if response.status_code == 200:
                data = response.json()
                if data['projects']:
                    return data['projects'][0]['issuetypes']
            return []
        except Exception as e:
            print(f"Warning: Could not fetch issue types: {str(e)}")
            return []

    def format_finding_as_issue(self, finding: Dict, app_metadata: Dict) -> Dict:
        """Format a security finding as a Jira issue"""
        
        # Determine issue type (Bug for security findings)
        issue_types = self.get_issue_types()
        issue_type_id = "10004"  # Default Bug type ID
        
        for issue_type in issue_types:
            if issue_type['name'].lower() in ['bug', 'security', 'vulnerability']:
                issue_type_id = issue_type['id']
                break

        # Map severity to priority
        priority_mapping = {
            'Critical': '1',  # Highest
            'High': '2',      # High  
            'Medium': '3',    # Medium
            'Low': '4',       # Low
            'Info': '5'       # Lowest
        }
        
        priority_id = priority_mapping.get(finding.get('severity', 'Medium'), '3')
        
        # Build description with MASVS context
        description_parts = [
            f"*Security Finding Details:*",
            f"• *App:* {app_metadata.get('app_name', 'Unknown')}",
            f"• *Package:* {app_metadata.get('package_name', 'N/A')}",
            f"• *Version:* {app_metadata.get('version', 'N/A')}",
            f"• *Severity:* {finding.get('severity', 'Medium')}",
            f"• *Category:* {finding.get('category', 'N/A')}",
            "",
            f"*Description:*",
            finding.get('description', 'No description available'),
            ""
        ]
        
        # Add MASVS context if available
        if finding.get('masvs_context'):
            description_parts.extend([
                "*OWASP MASVS Mapping:*"
            ])
            for context in finding['masvs_context']:
                description_parts.append(
                    f"• *{context['requirement_id']}* ({context['category']}): {context['requirement_name']}"
                )
            description_parts.append("")
        
        # Add technical details
        if finding.get('file_path'):
            description_parts.extend([
                "*Technical Details:*",
                f"• *File:* {finding['file_path']}"
            ])
            
            if finding.get('line_number'):
                description_parts.append(f"• *Line:* {finding['line_number']}")
        
        # Add recommendation
        if finding.get('recommendation'):
            description_parts.extend([
                "",
                "*Recommendation:*",
                finding['recommendation']
            ])
        
        # Create labels
        labels = ['security', 'mobile-app', f"severity-{finding.get('severity', 'medium').lower()}"]
        
        if finding.get('masvs_requirements'):
            labels.extend([f"masvs-{req.lower().replace('_', '-')}" for req in finding['masvs_requirements']])
        
        # Build issue data
        issue_data = {
            "fields": {
                "project": {"key": self.project_key},
                "summary": f"[Security] {finding.get('title', 'Security Finding')} - {app_metadata.get('app_name', 'Mobile App')}",
                "description": {
                    "type": "doc",
                    "version": 1,
                    "content": [
                        {
                            "type": "paragraph",
                            "content": [
                                {
                                    "type": "text",
                                    "text": "\n".join(description_parts)
                                }
                            ]
                        }
                    ]
                },
                "issuetype": {"id": issue_type_id},
                "priority": {"id": priority_id},
                "labels": labels
            }
        }
        
        return issue_data

    def process_findings(self, masvs_results: Dict, reports_dir: str) -> Dict:
        """Process all findings and create Jira issues"""
        created_issues = []
        failed_issues = []
        
        for app_result in masvs_results.get('results', []):
            app_metadata = app_result.get('metadata', {})
            findings = app_result.get('findings', [])
            
            print(f"\n📱 Processing app: {app_metadata.get('app_name', 'Unknown')}")
            print(f"🔍 Found {len(findings)} security findings")
            
            # Group findings by severity for better organization
            severity_groups = {}
            for finding in findings:
                severity = finding.get('severity', 'Medium')
                if severity not in severity_groups:
                    severity_groups[severity] = []
                severity_groups[severity].append(finding)
            
            # Create issues for high/critical findings individually
            high_priority_findings = severity_groups.get('Critical', []) + severity_groups.get('High', [])
            
            for finding in high_priority_findings:
                issue_data = self.format_finding_as_issue(finding, app_metadata)
                issue_key = self.create_issue(issue_data)
                
                if issue_key:
                    created_issues.append({
                        'issue_key': issue_key,
                        'finding_id': finding.get('id'),
                        'severity': finding.get('severity'),
                        'title': finding.get('title')
                    })
                    
                    # Upload PDF report if available
                    pdf_files = list(Path(reports_dir).glob(f"*{app_metadata.get('file_hash', '')}*.pdf"))
                    for pdf_file in pdf_files:
                        self.upload_attachment(issue_key, str(pdf_file))
                        
                else:
                    failed_issues.append(finding)
            
            # Create summary issue for medium/low findings
            medium_low_findings = severity_groups.get('Medium', []) + severity_groups.get('Low', []) + severity_groups.get('Info', [])
            
            if medium_low_findings:
                summary_finding = {
                    'id': f"summary_{app_metadata.get('file_hash', 'unknown')}",
                    'title': f"Security Review Summary - {len(medium_low_findings)} Medium/Low Issues",
                    'description': f"Summary of {len(medium_low_findings)} medium and low priority security findings",
                    'severity': 'Medium',
                    'category': 'security_summary',
                    'recommendation': 'Review and address the identified security issues to improve app security posture'
                }
                
                issue_data = self.format_finding_as_issue(summary_finding, app_metadata)
                issue_key = self.create_issue(issue_data)
                
                if issue_key:
                    created_issues.append({
                        'issue_key': issue_key,
                        'finding_id': summary_finding['id'],
                        'severity': 'Medium',
                        'title': summary_finding['title'],
                        'type': 'summary'
                    })
        
        return {
            'created_issues': created_issues,
            'failed_issues': failed_issues,
            'summary': {
                'total_created': len(created_issues),
                'total_failed': len(failed_issues)
            }
        }

def main():
    parser = argparse.ArgumentParser(description='Create Jira issues from security findings')
    parser.add_argument('--input', required=True, help='MASVS mapped results JSON file')
    parser.add_argument('--attach-reports', help='Directory containing PDF reports to attach')
    
    args = parser.parse_args()
    
    # Get Jira configuration from environment
    jira_url = os.getenv('JIRA_URL')
    jira_username = os.getenv('JIRA_USERNAME')
    jira_api_token = os.getenv('JIRA_API_TOKEN')
    jira_project_key = os.getenv('JIRA_PROJECT_KEY')
    
    if not all([jira_url, jira_username, jira_api_token, jira_project_key]):
        print("❌ Missing Jira configuration. Please set environment variables:")
        print("   JIRA_URL, JIRA_USERNAME, JIRA_API_TOKEN, JIRA_PROJECT_KEY")
        return
    
    # Load MASVS results
    with open(args.input, 'r') as f:
        masvs_results = json.load(f)
    
    # Initialize Jira client
    jira_client = JiraClient(jira_url, jira_username, jira_api_token, jira_project_key)
    
    # Process findings and create issues
    reports_dir = args.attach_reports or './scan-results'
    result = jira_client.process_findings(masvs_results, reports_dir)
    
    # Print summary
    print(f"\n🎉 Jira integration completed!")
    print(f"✅ Created issues: {result['summary']['total_created']}")
    print(f"❌ Failed issues: {result['summary']['total_failed']}")
    
    if result['created_issues']:
        print(f"\n📋 Created Issues:")
        for issue in result['created_issues']:
            print(f"  • {issue['issue_key']}: {issue['title']} ({issue['severity']})")
    
    # Save results
    output_file = 'jira_integration_results.json'
    with open(output_file, 'w') as f:
        json.dump(result, f, indent=2)
    
    print(f"\n💾 Results saved to: {output_file}")

if __name__ == '__main__':
    main()