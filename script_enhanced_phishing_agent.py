#!/usr/bin/env python3
"""
Enhanced Phishing Detection Agent with Behavioral Analysis

This enhanced version includes browser automation for behavioral analysis,
improved threat intelligence integration, and enhanced reporting capabilities.
"""

import os
import re
import json
import email
import hashlib
import requests
import subprocess
import asyncio
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse, urljoin
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, asdict

import openai
from bs4 import BeautifulSoup

# Optional imports for enhanced functionality
try:
    from playwright.async_api import async_playwright

    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False
    print("Warning: Playwright not available. Behavioral analysis will be limited.")


@dataclass
class PhishingIndicator:
    """Represents a phishing indicator found during analysis."""

    type: str  # 'header', 'content', 'url', 'domain', 'behavioral'
    severity: str  # 'low', 'medium', 'high', 'critical'
    description: str
    evidence: str
    confidence: float  # 0.0 to 1.0
    timestamp: str = None

    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now().isoformat()


@dataclass
class BehavioralAnalysisResult:
    """Results from behavioral analysis of a URL."""

    url: str
    accessible: bool
    final_url: str
    status_code: int
    content_type: str
    title: str
    forms_detected: List[Dict[str, Any]]
    javascript_detected: bool
    external_resources: List[str]
    screenshots: List[str]
    network_requests: List[Dict[str, Any]]
    suspicious_behaviors: List[str]


@dataclass
class EnhancedAnalysisResult:
    """Enhanced analysis results with behavioral data."""

    email_metadata: Dict[str, Any]
    header_analysis: Dict[str, Any]
    content_analysis: Dict[str, Any]
    url_analysis: List[Dict[str, Any]]
    behavioral_analysis: List[BehavioralAnalysisResult]
    indicators: List[PhishingIndicator]
    verdict: str  # 'legitimate', 'suspicious', 'phishing'
    confidence_score: float
    recommendations: List[str]
    analysis_timestamp: str
    processing_time: float


class EnhancedEmailParser:
    """Enhanced email parser with additional metadata extraction."""

    def __init__(self):
        self.parsed_email = None

    def parse_eml_file(self, file_path: str) -> Dict[str, Any]:
        """Parse an .eml file and extract comprehensive information."""
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                self.parsed_email = email.message_from_file(f)

            # Extract comprehensive metadata
            metadata = {
                "subject": self.parsed_email.get("Subject", ""),
                "from": self.parsed_email.get("From", ""),
                "to": self.parsed_email.get("To", ""),
                "cc": self.parsed_email.get("Cc", ""),
                "bcc": self.parsed_email.get("Bcc", ""),
                "date": self.parsed_email.get("Date", ""),
                "message_id": self.parsed_email.get("Message-ID", ""),
                "return_path": self.parsed_email.get("Return-Path", ""),
                "sender": self.parsed_email.get("Sender", ""),
                "reply_to": self.parsed_email.get("Reply-To", ""),
                "received_headers": self._extract_received_headers(),
                "authentication_results": self.parsed_email.get(
                    "Authentication-Results", ""
                ),
                "headers": dict(self.parsed_email.items()),
                "body_text": self._extract_text_body(),
                "body_html": self._extract_html_body(),
                "urls": self._extract_urls(),
                "attachments": self._extract_attachments(),
                "message_size": self._calculate_message_size(),
                "encoding": self._detect_encoding(),
                "language": self._detect_language(),
            }

            return metadata

        except Exception as e:
            raise Exception(f"Failed to parse email file: {str(e)}")

    def _extract_received_headers(self) -> List[str]:
        """Extract all Received headers for routing analysis."""
        return self.parsed_email.get_all("Received") or []

    def _extract_attachments(self) -> List[Dict[str, Any]]:
        """Extract attachment metadata."""
        attachments = []
        if self.parsed_email.is_multipart():
            for part in self.parsed_email.walk():
                if part.get_content_disposition() == "attachment":
                    filename = part.get_filename()
                    if filename:
                        attachments.append(
                            {
                                "filename": filename,
                                "content_type": part.get_content_type(),
                                "size": len(part.get_payload(decode=True) or b""),
                                "hash": hashlib.sha256(
                                    part.get_payload(decode=True) or b""
                                ).hexdigest(),
                            }
                        )
        return attachments

    def _calculate_message_size(self) -> int:
        """Calculate total message size in bytes."""
        return len(str(self.parsed_email).encode("utf-8"))

    def _detect_encoding(self) -> str:
        """Detect message encoding."""
        charset = self.parsed_email.get_content_charset()
        return charset or "utf-8"

    def _detect_language(self) -> str:
        """Attempt to detect message language."""
        # Simple language detection based on common words
        text = self._extract_text_body().lower()

        # Basic language indicators
        english_indicators = ["the", "and", "you", "your", "account", "security"]
        spanish_indicators = ["el", "la", "y", "su", "cuenta", "seguridad"]
        french_indicators = ["le", "la", "et", "votre", "compte", "sécurité"]

        english_score = sum(1 for word in english_indicators if word in text)
        spanish_score = sum(1 for word in spanish_indicators if word in text)
        french_score = sum(1 for word in french_indicators if word in text)

        if english_score >= spanish_score and english_score >= french_score:
            return "english"
        elif spanish_score >= french_score:
            return "spanish"
        elif french_score > 0:
            return "french"
        else:
            return "unknown"

    def _extract_text_body(self) -> str:
        """Extract plain text body from email."""
        if self.parsed_email.is_multipart():
            for part in self.parsed_email.walk():
                if part.get_content_type() == "text/plain":
                    return part.get_payload(decode=True).decode(
                        "utf-8", errors="ignore"
                    )
        else:
            if self.parsed_email.get_content_type() == "text/plain":
                return self.parsed_email.get_payload(decode=True).decode(
                    "utf-8", errors="ignore"
                )
        return ""

    def _extract_html_body(self) -> str:
        """Extract HTML body from email."""
        if self.parsed_email.is_multipart():
            for part in self.parsed_email.walk():
                if part.get_content_type() == "text/html":
                    return part.get_payload(decode=True).decode(
                        "utf-8", errors="ignore"
                    )
        else:
            if self.parsed_email.get_content_type() == "text/html":
                return self.parsed_email.get_payload(decode=True).decode(
                    "utf-8", errors="ignore"
                )
        return ""

    def _extract_urls(self) -> List[str]:
        """Extract all URLs from email content."""
        urls = []

        # Extract from text body
        text_body = self._extract_text_body()
        if text_body:
            urls.extend(
                re.findall(
                    r"http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+",
                    text_body,
                )
            )

        # Extract from HTML body
        html_body = self._extract_html_body()
        if html_body:
            soup = BeautifulSoup(html_body, "html.parser")
            for link in soup.find_all("a", href=True):
                urls.append(link["href"])

            # Also extract from img src, script src, etc.
            for img in soup.find_all("img", src=True):
                urls.append(img["src"])
            for script in soup.find_all("script", src=True):
                urls.append(script["src"])

        return list(set(urls))  # Remove duplicates


class BehavioralAnalyzer:
    """Performs behavioral analysis of URLs using browser automation."""

    def __init__(self):
        self.screenshots_dir = Path("screenshots")
        self.screenshots_dir.mkdir(exist_ok=True)

    async def analyze_url_behavior(
        self, url: str, timeout: int = 30
    ) -> BehavioralAnalysisResult:
        """Perform comprehensive behavioral analysis of a URL."""
        if not PLAYWRIGHT_AVAILABLE:
            return self._create_limited_result(url)

        result = BehavioralAnalysisResult(
            url=url,
            accessible=False,
            final_url=url,
            status_code=0,
            content_type="",
            title="",
            forms_detected=[],
            javascript_detected=False,
            external_resources=[],
            screenshots=[],
            network_requests=[],
            suspicious_behaviors=[],
        )

        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                context = await browser.new_context(
                    viewport={"width": 1280, "height": 720},
                    user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                )

                page = await context.new_page()

                # Monitor network requests
                network_requests = []

                async def handle_request(request):
                    network_requests.append(
                        {
                            "url": request.url,
                            "method": request.method,
                            "resource_type": request.resource_type,
                            "headers": dict(request.headers),
                        }
                    )

                page.on("request", handle_request)

                # Navigate to URL
                try:
                    response = await page.goto(
                        url, timeout=timeout * 1000, wait_until="networkidle"
                    )
                    result.accessible = True
                    result.status_code = response.status
                    result.final_url = page.url
                    result.network_requests = network_requests

                    # Get page title
                    result.title = await page.title()

                    # Take screenshot
                    screenshot_path = (
                        self.screenshots_dir
                        / f"behavioral_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png"
                    )
                    await page.screenshot(path=str(screenshot_path))
                    result.screenshots.append(str(screenshot_path))

                    # Analyze forms
                    forms = await page.query_selector_all("form")
                    for i, form in enumerate(forms):
                        form_data = await self._analyze_form(form, i)
                        result.forms_detected.append(form_data)

                    # Check for JavaScript
                    scripts = await page.query_selector_all("script")
                    result.javascript_detected = len(scripts) > 0

                    # Identify external resources
                    result.external_resources = [
                        req["url"]
                        for req in network_requests
                        if not req["url"].startswith(result.final_url)
                    ]

                    # Detect suspicious behaviors
                    result.suspicious_behaviors = (
                        await self._detect_suspicious_behaviors(page)
                    )

                except Exception as e:
                    result.suspicious_behaviors.append(f"Navigation error: {str(e)}")

                await browser.close()

        except Exception as e:
            result.suspicious_behaviors.append(f"Analysis error: {str(e)}")

        return result

    async def _analyze_form(self, form, form_index: int) -> Dict[str, Any]:
        """Analyze a form element for suspicious characteristics."""
        form_data = {
            "index": form_index,
            "action": await form.get_attribute("action") or "",
            "method": await form.get_attribute("method") or "GET",
            "fields": [],
            "suspicious_indicators": [],
        }

        # Analyze form fields
        inputs = await form.query_selector_all("input")
        for input_elem in inputs:
            field_type = await input_elem.get_attribute("type") or "text"
            field_name = await input_elem.get_attribute("name") or ""
            field_placeholder = await input_elem.get_attribute("placeholder") or ""

            form_data["fields"].append(
                {
                    "type": field_type,
                    "name": field_name,
                    "placeholder": field_placeholder,
                }
            )

            # Check for credential fields
            if field_type.lower() in ["password", "email"] or any(
                keyword in field_name.lower()
                for keyword in ["password", "email", "user", "login"]
            ):
                form_data["suspicious_indicators"].append(
                    f"Credential field detected: {field_name}"
                )

        # Check for hidden fields
        hidden_inputs = await form.query_selector_all('input[type="hidden"]')
        if hidden_inputs:
            form_data["suspicious_indicators"].append(
                f"Hidden fields detected: {len(hidden_inputs)}"
            )

        return form_data

    async def _detect_suspicious_behaviors(self, page) -> List[str]:
        """Detect various suspicious behaviors on the page."""
        behaviors = []

        try:
            # Check for auto-redirects
            current_url = page.url
            await page.wait_for_timeout(2000)  # Wait 2 seconds
            if page.url != current_url:
                behaviors.append("Automatic redirect detected")

            # Check for pop-ups or alerts
            page.on(
                "dialog",
                lambda dialog: behaviors.append(f"Dialog detected: {dialog.message}"),
            )

            # Check for suspicious JavaScript patterns
            js_content = await page.evaluate(
                """
                () => {
                    const scripts = Array.from(document.querySelectorAll('script'));
                    const suspiciousPatterns = ['eval(', 'document.write', 'innerHTML', 'fromCharCode'];
                    let suspicious = [];
                    
                    scripts.forEach(script => {
                        if (script.innerHTML) {
                            suspiciousPatterns.forEach(pattern => {
                                if (script.innerHTML.includes(pattern)) {
                                    suspicious.push(pattern);
                                }
                            });
                        }
                    });
                    
                    return suspicious;
                }
            """
            )

            if js_content:
                behaviors.append(
                    f"Suspicious JavaScript patterns: {', '.join(js_content)}"
                )

            # Check for credential harvesting indicators
            password_fields = await page.query_selector_all('input[type="password"]')
            if password_fields:
                behaviors.append(f"Password fields detected: {len(password_fields)}")

            # Check for urgency indicators in text
            page_text = await page.text_content("body")
            urgency_keywords = [
                "urgent",
                "immediate",
                "expire",
                "suspend",
                "verify now",
                "act now",
            ]
            found_keywords = [
                keyword
                for keyword in urgency_keywords
                if keyword.lower() in page_text.lower()
            ]
            if found_keywords:
                behaviors.append(
                    f"Urgency language detected: {', '.join(found_keywords)}"
                )

        except Exception as e:
            behaviors.append(f"Behavior detection error: {str(e)}")

        return behaviors

    def _create_limited_result(self, url: str) -> BehavioralAnalysisResult:
        """Create a limited result when Playwright is not available."""
        return BehavioralAnalysisResult(
            url=url,
            accessible=False,
            final_url=url,
            status_code=0,
            content_type="",
            title="",
            forms_detected=[],
            javascript_detected=False,
            external_resources=[],
            screenshots=[],
            network_requests=[],
            suspicious_behaviors=[
                "Behavioral analysis unavailable - Playwright not installed"
            ],
        )


class EnhancedPhishingDetectionAgent:
    """Enhanced phishing detection agent with behavioral analysis."""

    def __init__(self):
        self.email_parser = EnhancedEmailParser()
        self.behavioral_analyzer = BehavioralAnalyzer()
        self.client = openai.OpenAI() if os.getenv("OPENAI_API_KEY") else None

    async def analyze_email(self, eml_file_path: str) -> EnhancedAnalysisResult:
        """Perform comprehensive analysis including behavioral analysis."""
        start_time = datetime.now()

        print(f"Starting enhanced analysis of {eml_file_path}")

        # Parse email
        email_metadata = self.email_parser.parse_eml_file(eml_file_path)
        print(f"Parsed email with subject: {email_metadata['subject']}")

        # Perform behavioral analysis on URLs
        behavioral_results = []
        for url in email_metadata["urls"][:3]:  # Limit to first 3 URLs for performance
            print(f"Analyzing URL behavior: {url}")
            behavior_result = await self.behavioral_analyzer.analyze_url_behavior(url)
            behavioral_results.append(behavior_result)

        # Generate comprehensive indicators
        all_indicators = self._generate_comprehensive_indicators(
            email_metadata, behavioral_results
        )

        # Calculate verdict
        verdict, confidence_score = self._calculate_enhanced_verdict(
            all_indicators, behavioral_results
        )

        # Generate recommendations
        recommendations = self._generate_enhanced_recommendations(
            all_indicators, behavioral_results, verdict
        )

        processing_time = (datetime.now() - start_time).total_seconds()

        return EnhancedAnalysisResult(
            email_metadata=email_metadata,
            header_analysis=self._analyze_headers(email_metadata["headers"]),
            content_analysis=self._analyze_content(email_metadata),
            url_analysis=[],  # Simplified for this version
            behavioral_analysis=behavioral_results,
            indicators=all_indicators,
            verdict=verdict,
            confidence_score=confidence_score,
            recommendations=recommendations,
            analysis_timestamp=datetime.now().isoformat(),
            processing_time=processing_time,
        )

    def _generate_comprehensive_indicators(
        self,
        email_metadata: Dict[str, Any],
        behavioral_results: List[BehavioralAnalysisResult],
    ) -> List[PhishingIndicator]:
        """Generate comprehensive indicators from all analysis sources."""
        indicators = []

        # Header-based indicators
        auth_results = email_metadata.get("authentication_results", "")
        if "spf=fail" in auth_results.lower():
            indicators.append(
                PhishingIndicator(
                    type="header",
                    severity="high",
                    description="SPF authentication failed",
                    evidence=f"Authentication-Results: {auth_results}",
                    confidence=0.8,
                )
            )

        if "dmarc=fail" in auth_results.lower():
            indicators.append(
                PhishingIndicator(
                    type="header",
                    severity="high",
                    description="DMARC authentication failed",
                    evidence=f"Authentication-Results: {auth_results}",
                    confidence=0.8,
                )
            )

        # Research headers
        research_headers = [
            k for k in email_metadata["headers"].keys() if k.startswith("X-Research")
        ]
        if research_headers:
            indicators.append(
                PhishingIndicator(
                    type="header",
                    severity="critical",
                    description="Research/testing headers detected",
                    evidence=f"Headers: {', '.join(research_headers)}",
                    confidence=0.9,
                )
            )

        # Behavioral indicators
        for behavior_result in behavioral_results:
            if behavior_result.forms_detected:
                for form in behavior_result.forms_detected:
                    if form["suspicious_indicators"]:
                        indicators.append(
                            PhishingIndicator(
                                type="behavioral",
                                severity="high",
                                description="Credential harvesting form detected",
                                evidence=f"Form with suspicious fields: {', '.join(form['suspicious_indicators'])}",
                                confidence=0.8,
                            )
                        )

            for suspicious_behavior in behavior_result.suspicious_behaviors:
                severity = (
                    "high" if "password" in suspicious_behavior.lower() else "medium"
                )
                indicators.append(
                    PhishingIndicator(
                        type="behavioral",
                        severity=severity,
                        description=f"Suspicious behavior: {suspicious_behavior}",
                        evidence=f"URL: {behavior_result.url}",
                        confidence=0.7,
                    )
                )

        return indicators

    def _analyze_headers(self, headers: Dict[str, str]) -> Dict[str, Any]:
        """Analyze email headers."""
        return {
            "authentication_results": headers.get("Authentication-Results", ""),
            "spf_result": (
                "fail"
                if "spf=fail" in headers.get("Authentication-Results", "").lower()
                else "unknown"
            ),
            "dmarc_result": (
                "fail"
                if "dmarc=fail" in headers.get("Authentication-Results", "").lower()
                else "unknown"
            ),
        }

    def _analyze_content(self, email_metadata: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze email content."""
        return {
            "subject": email_metadata["subject"],
            "language": email_metadata.get("language", "unknown"),
            "size": email_metadata.get("message_size", 0),
            "attachments_count": len(email_metadata.get("attachments", [])),
        }

    def _calculate_enhanced_verdict(
        self,
        indicators: List[PhishingIndicator],
        behavioral_results: List[BehavioralAnalysisResult],
    ) -> Tuple[str, float]:
        """Calculate enhanced verdict including behavioral analysis."""
        if not indicators:
            return "legitimate", 0.1

        # Weight indicators by severity
        severity_weights = {"low": 1, "medium": 2, "high": 3, "critical": 4}

        total_score = 0
        max_possible_score = 0

        for indicator in indicators:
            weight = severity_weights.get(indicator.severity, 1)
            score = indicator.confidence * weight
            total_score += score
            max_possible_score += weight

        if max_possible_score == 0:
            confidence_score = 0.0
        else:
            confidence_score = min(total_score / max_possible_score, 1.0)

        # Boost confidence if behavioral analysis found credential harvesting
        for behavior_result in behavioral_results:
            if behavior_result.forms_detected:
                for form in behavior_result.forms_detected:
                    if any(
                        "password" in indicator.lower()
                        for indicator in form.get("suspicious_indicators", [])
                    ):
                        confidence_score = min(confidence_score + 0.2, 1.0)

        # Determine verdict
        critical_indicators = [i for i in indicators if i.severity == "critical"]
        high_indicators = [i for i in indicators if i.severity == "high"]

        if critical_indicators or confidence_score > 0.7:
            verdict = "phishing"
        elif high_indicators or confidence_score > 0.4:
            verdict = "suspicious"
        else:
            verdict = "legitimate"

        return verdict, confidence_score

    def _generate_enhanced_recommendations(
        self,
        indicators: List[PhishingIndicator],
        behavioral_results: List[BehavioralAnalysisResult],
        verdict: str,
    ) -> List[str]:
        """Generate enhanced recommendations including behavioral insights."""
        recommendations = []

        if verdict == "phishing":
            recommendations.extend(
                [
                    "CRITICAL: This email is identified as a phishing attempt",
                    "Do not click any links or download attachments",
                    "Do not provide any credentials or personal information",
                    "Report this email to your security team immediately",
                    "Delete the email from your inbox",
                ]
            )

        # Add behavioral-specific recommendations
        for behavior_result in behavioral_results:
            if behavior_result.forms_detected:
                recommendations.append(
                    "WARNING: Credential harvesting forms detected on linked pages"
                )

            if any(
                "password" in behavior.lower()
                for behavior in behavior_result.suspicious_behaviors
            ):
                recommendations.append(
                    "ALERT: Password fields detected - never enter real credentials"
                )

        return recommendations

    def generate_enhanced_report(
        self, analysis_result: EnhancedAnalysisResult, output_file: str = None
    ) -> str:
        """Generate comprehensive enhanced report."""
        report = f"""
# Enhanced Phishing Detection Report

**Generated:** {analysis_result.analysis_timestamp}
**Processing Time:** {analysis_result.processing_time:.2f} seconds

## Executive Summary

**Verdict:** {analysis_result.verdict.upper()}
**Confidence Score:** {analysis_result.confidence_score:.2f}/1.00
**Risk Level:** {'HIGH' if analysis_result.verdict == 'phishing' else 'MEDIUM' if analysis_result.verdict == 'suspicious' else 'LOW'}

## Email Analysis

### Metadata
- **Subject:** {analysis_result.email_metadata['subject']}
- **From:** {analysis_result.email_metadata['from']}
- **To:** {analysis_result.email_metadata['to']}
- **Language:** {analysis_result.email_metadata.get('language', 'Unknown')}
- **Size:** {analysis_result.email_metadata.get('message_size', 0)} bytes
- **Attachments:** {len(analysis_result.email_metadata.get('attachments', []))}

### Authentication Results
- **SPF:** {analysis_result.header_analysis.get('spf_result', 'Unknown')}
- **DMARC:** {analysis_result.header_analysis.get('dmarc_result', 'Unknown')}

## Behavioral Analysis Results

"""

        for i, behavior in enumerate(analysis_result.behavioral_analysis, 1):
            report += f"""
### URL {i}: {behavior.url}
- **Accessible:** {'Yes' if behavior.accessible else 'No'}
- **Final URL:** {behavior.final_url}
- **Status Code:** {behavior.status_code}
- **Title:** {behavior.title}
- **Forms Detected:** {len(behavior.forms_detected)}
- **JavaScript:** {'Yes' if behavior.javascript_detected else 'No'}
- **External Resources:** {len(behavior.external_resources)}
- **Screenshots:** {len(behavior.screenshots)}
- **Suspicious Behaviors:** {len(behavior.suspicious_behaviors)}

"""

            if behavior.suspicious_behaviors:
                report += "**Detected Behaviors:**\n"
                for behavior_desc in behavior.suspicious_behaviors:
                    report += f"- {behavior_desc}\n"

        # Add indicators section
        if analysis_result.indicators:
            report += (
                f"\n## Security Indicators ({len(analysis_result.indicators)} found)\n"
            )

            for severity in ["critical", "high", "medium", "low"]:
                severity_indicators = [
                    i for i in analysis_result.indicators if i.severity == severity
                ]
                if severity_indicators:
                    report += f"\n### {severity.upper()} Severity\n"
                    for indicator in severity_indicators:
                        report += f"- **{indicator.description}** (Confidence: {indicator.confidence:.2f})\n"
                        report += f"  - Type: {indicator.type}\n"
                        report += f"  - Evidence: {indicator.evidence}\n"

        # Add recommendations
        if analysis_result.recommendations:
            report += f"\n## Recommendations\n"
            for i, rec in enumerate(analysis_result.recommendations, 1):
                report += f"{i}. {rec}\n"

        report += f"\n---\n*Enhanced report generated by AI Phishing Detection Agent*\n"

        if output_file:
            with open(output_file, "w", encoding="utf-8") as f:
                f.write(report)
            print(f"Enhanced report saved to {output_file}")

        return report


async def main():
    """Main function for enhanced agent."""
    import sys

    if len(sys.argv) != 2:
        print("Usage: python enhanced_phishing_agent.py <email_file.eml>")
        sys.exit(1)

    eml_file = sys.argv[1]

    if not os.path.exists(eml_file):
        print(f"Error: File {eml_file} not found")
        sys.exit(1)

    # Initialize enhanced agent
    agent = EnhancedPhishingDetectionAgent()
    # agent.client.responses.create({"model": "gpt-5-mini"}) if agent.client else None

    try:
        # Analyze email
        result = await agent.analyze_email(eml_file)

        # Generate report
        report_file = (
            f"enhanced_phishing_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        )
        report = agent.generate_enhanced_report(result, report_file)

        # Print summary
        print(f"\n{'='*60}")
        print(f"ENHANCED ANALYSIS COMPLETE")
        print(f"{'='*60}")
        print(f"Verdict: {result.verdict.upper()}")
        print(f"Confidence: {result.confidence_score:.2f}")
        print(f"Indicators: {len(result.indicators)}")
        print(f"URLs Analyzed: {len(result.behavioral_analysis)}")
        print(f"Processing Time: {result.processing_time:.2f}s")
        print(f"Report saved: {report_file}")
        print(f"{'='*60}")

    except Exception as e:
        print(f"Error during analysis: {str(e)}")
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
