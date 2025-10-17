#!/usr/bin/env python3
"""
Security Report Generator
Generates comprehensive security reports from MASVS mapped results
"""

import json
import argparse
from datetime import datetime
from pathlib import Path

class SecurityReportGenerator:
    def __init__(self):
        self.report_template = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Mobile Security Assessment Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; line-height: 1.6; }
        .header { background: #2c3e50; color: white; padding: 20px; border-radius: 5px; }
        .summary { background: #ecf0f1; padding: 15px; margin: 20px 0; border-radius: 5px; }
        .compliance-score { font-size: 2em; font-weight: bold; text-align: center; margin: 20px 0; }
        .high-score { color: #27ae60; }
        .medium-score { color: #f39c12; }
        .low-score { color: #e74c3c; }
        .category { margin: 20px 0; padding: 15px; border-left: 4px solid #3498db; }
        .finding { background: #f8f9fa; margin: 10px 0; padding: 15px; border-radius: 5px; }
        .severity-critical { border-left: 4px solid #e74c3c; }
        .severity-high { border-left: 4px solid #fd7e14; }
        .severity-medium { border-left: 4px solid #ffc107; }
        .severity-low { border-left: 4px solid #28a745; }
        .masvs-tag { background: #007bff; color: white; padding: 2px 8px; border-radius: 3px; font-size: 0.8em; margin: 2px; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; }
        th, td { border: 1px solid #ddd; padding: 12px; text-align: left; }
        th { background-color: #f2f2f2; }
        .chart { text-align: center; margin: 20px 0; }
    </style>
</head>
<body>
    <div class="header">
        <h1>🔒 Mobile Security Assessment Report</h1>
        <p>Generated on: {report_date}</p>
        <p>OWASP MASVS Version: {masvs_version}</p>
    </div>

    <div class="summary">
        <h2>📊 Executive Summary</h2>
        <p><strong>Applications Scanned:</strong> {total_apps}</p>
        <p><strong>Total Security Findings:</strong> {total_findings}</p>
        <p><strong>Critical Issues:</strong> {critical_count}</p>
        <p><strong>High Priority Issues:</strong> {high_count}</p>
    </div>

    <div class="compliance-score {score_class}">
        🎯 Overall OWASP MASVS Compliance: {compliance_score}%
    </div>

    <h2>📋 MASVS Category Compliance</h2>
    <table>
        <thead>
            <tr>
                <th>Category</th>
                <th>Compliance %</th>
                <th>Compliant Requirements</th>
                <th>Total Requirements</th>
                <th>Violations</th>
            </tr>
        </thead>
        <tbody>
            {category_rows}
        </tbody>
    </table>

    <h2>🔍 Detailed Findings by Application</h2>
    {app_sections}

    <div class="summary">
        <h2>🎯 Recommendations</h2>
        <ul>
            <li><strong>Immediate Action Required:</strong> Address all Critical and High severity findings</li>
            <li><strong>Security Training:</strong> Provide secure coding training for development team</li>
            <li><strong>Code Review:</strong> Implement security-focused code review process</li>
            <li><strong>Continuous Monitoring:</strong> Integrate security scanning into CI/CD pipeline</li>
            <li><strong>OWASP MASVS:</strong> Work towards achieving higher MASVS compliance scores</li>
        </ul>
    </div>

    <div class="summary">
        <h2>📚 Resources</h2>
        <ul>
            <li><a href="https://owasp.org/www-project-mobile-app-security/">OWASP Mobile Application Security</a></li>
            <li><a href="https://github.com/OWASP/owasp-masvs">OWASP MASVS Documentation</a></li>
            <li><a href="https://github.com/MobSF/Mobile-Security-Framework-MobSF">MobSF Documentation</a></li>
        </ul>
    </div>
</body>
</html>
        """

    def generate_html_report(self, masvs_results: dict) -> str:
        """Generate HTML security report"""
        
        # Extract summary data
        scan_summary = masvs_results.get('scan_summary', {})
        overall_compliance = masvs_results.get('overall_masvs_compliance', {})
        
        total_apps = scan_summary.get('total_apps', 0)
        total_findings = scan_summary.get('total_findings', 0)
        
        # Count severity levels
        severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Info': 0}
        
        for app_result in masvs_results.get('results', []):
            app_severity = app_result.get('severity_summary', {})
            for severity, count in app_severity.items():
                if severity in severity_counts:
                    severity_counts[severity] += count
        
        # Compliance score styling
        compliance_score = overall_compliance.get('overall_compliance_percentage', 0)
        if compliance_score >= 80:
            score_class = 'high-score'
        elif compliance_score >= 60:
            score_class = 'medium-score'
        else:
            score_class = 'low-score'
        
        # Generate category compliance table
        category_rows = ""
        category_compliance = overall_compliance.get('category_compliance', {})
        
        for category_id, compliance in category_compliance.items():
            category_rows += f"""
            <tr>
                <td>{compliance['name']}</td>
                <td>{compliance['compliance_percentage']:.1f}%</td>
                <td>{compliance['compliant_requirements']}</td>
                <td>{compliance['total_requirements']}</td>
                <td>{compliance['violated_requirements']}</td>
            </tr>
            """
        
        # Generate app sections
        app_sections = ""
        for app_result in masvs_results.get('results', []):
            app_metadata = app_result.get('metadata', {})
            findings = app_result.get('findings', [])
            
            app_sections += f"""
            <div class="category">
                <h3>📱 {app_metadata.get('app_name', 'Unknown App')}</h3>
                <p><strong>Package:</strong> {app_metadata.get('package_name', 'N/A')}</p>
                <p><strong>Version:</strong> {app_metadata.get('version', 'N/A')}</p>
                <p><strong>Findings:</strong> {len(findings)}</p>
                
                <h4>Security Findings:</h4>
            """
            
            # Sort findings by severity
            severity_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}
            sorted_findings = sorted(findings, key=lambda x: severity_order.get(x.get('severity', 'Medium'), 2))
            
            for finding in sorted_findings[:10]:  # Show top 10 findings
                severity = finding.get('severity', 'Medium').lower()
                masvs_tags = ""
                
                for req in finding.get('masvs_requirements', []):
                    masvs_tags += f'<span class="masvs-tag">{req}</span>'
                
                app_sections += f"""
                <div class="finding severity-{severity}">
                    <h5>{finding.get('title', 'Security Finding')}</h5>
                    <p><strong>Severity:</strong> {finding.get('severity', 'Medium')}</p>
                    <p><strong>Category:</strong> {finding.get('category', 'N/A')}</p>
                    <p>{finding.get('description', 'No description available')[:200]}...</p>
                    <div>{masvs_tags}</div>
                </div>
                """
            
            if len(findings) > 10:
                app_sections += f"<p><em>... and {len(findings) - 10} more findings</em></p>"
            
            app_sections += "</div>"
        
        # Fill template
        report_html = self.report_template.format(
            report_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            masvs_version=masvs_results.get('masvs_version', '2.0'),
            total_apps=total_apps,
            total_findings=total_findings,
            critical_count=severity_counts['Critical'],
            high_count=severity_counts['High'],
            compliance_score=compliance_score,
            score_class=score_class,
            category_rows=category_rows,
            app_sections=app_sections
        )
        
        return report_html

    def generate_json_summary(self, masvs_results: dict) -> dict:
        """Generate JSON summary report"""
        
        summary = {
            'report_metadata': {
                'generated_at': datetime.now().isoformat(),
                'masvs_version': masvs_results.get('masvs_version', '2.0'),
                'report_type': 'mobile_security_assessment'
            },
            'executive_summary': {
                'total_applications': masvs_results.get('scan_summary', {}).get('total_apps', 0),
                'total_findings': masvs_results.get('scan_summary', {}).get('total_findings', 0),
                'overall_compliance_percentage': masvs_results.get('overall_masvs_compliance', {}).get('overall_compliance_percentage', 0)
            },
            'severity_distribution': {},
            'masvs_compliance': masvs_results.get('overall_masvs_compliance', {}),
            'applications': []
        }
        
        # Calculate severity distribution
        severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Info': 0}
        
        for app_result in masvs_results.get('results', []):
            app_severity = app_result.get('severity_summary', {})
            for severity, count in app_severity.items():
                if severity in severity_counts:
                    severity_counts[severity] += count
            
            # Add app summary
            app_summary = {
                'name': app_result.get('metadata', {}).get('app_name', 'Unknown'),
                'package': app_result.get('metadata', {}).get('package_name', ''),
                'version': app_result.get('metadata', {}).get('version', ''),
                'findings_count': len(app_result.get('findings', [])),
                'severity_summary': app_result.get('severity_summary', {}),
                'masvs_compliance': app_result.get('masvs_compliance', {})
            }
            summary['applications'].append(app_summary)
        
        summary['severity_distribution'] = severity_counts
        
        return summary

def main():
    parser = argparse.ArgumentParser(description='Generate security assessment report')
    parser.add_argument('--input', required=True, help='MASVS mapped results JSON file')
    parser.add_argument('--output', required=True, help='Output HTML report file')
    parser.add_argument('--format', choices=['html', 'json', 'both'], default='html', help='Report format')
    
    args = parser.parse_args()
    
    # Load MASVS results
    with open(args.input, 'r') as f:
        masvs_results = json.load(f)
    
    generator = SecurityReportGenerator()
    
    if args.format in ['html', 'both']:
        # Generate HTML report
        html_report = generator.generate_html_report(masvs_results)
        
        html_output = args.output if args.output.endswith('.html') else f"{args.output}.html"
        with open(html_output, 'w') as f:
            f.write(html_report)
        
        print(f"✅ HTML report generated: {html_output}")
    
    if args.format in ['json', 'both']:
        # Generate JSON summary
        json_summary = generator.generate_json_summary(masvs_results)
        
        json_output = args.output.replace('.html', '.json') if args.output.endswith('.html') else f"{args.output}.json"
        with open(json_output, 'w') as f:
            json.dump(json_summary, f, indent=2)
        
        print(f"✅ JSON summary generated: {json_output}")
    
    print(f"\n🎉 Security report generation completed!")

if __name__ == '__main__':
    main()