"""
Phishing Header & Safe URL Analyzer Service
Analyzes raw email headers, inspects SPF/DKIM/DMARC verdicts, extracts URLs safely,
and evaluates sender domain alignment without opening links.
"""

import re
from typing import Dict, Any, List


class PhishingAnalyzerService:
    """Evaluates raw email headers and extracts safe link indicators."""

    @staticmethod
    def analyze_email_header(raw_header: str) -> Dict[str, Any]:
        """Parses email headers and detects authentication and spoofing risks."""
        lines = raw_header.splitlines()
        headers = {}
        curr_key = None

        for line in lines:
            if line.startswith((" ", "\t")) and curr_key:
                headers[curr_key] += " " + line.strip()
            elif ":" in line:
                key, val = line.split(":", 1)
                curr_key = key.strip().lower()
                headers[curr_key] = val.strip()

        from_addr = headers.get("from", "Unknown")
        return_path = headers.get("return-path", "Unknown")
        reply_to = headers.get("reply-to", "Same as From")
        subject = headers.get("subject", "(No Subject)")
        auth_results = headers.get("authentication-results", "").lower()

        # Check SPF, DKIM, DMARC
        spf_status = "PASS" if "spf=pass" in auth_results else ("FAIL" if "spf=fail" in auth_results else "NOT DETECTED")
        dkim_status = "PASS" if "dkim=pass" in auth_results else ("FAIL" if "dkim=fail" in auth_results else "NOT DETECTED")
        dmarc_status = "PASS" if "dmarc=pass" in auth_results else ("FAIL" if "dmarc=fail" in auth_results else "NOT DETECTED")

        # Sender Mismatch Check
        mismatches = []
        if return_path != "Unknown" and from_addr != "Unknown":
            from_domain = from_addr.split("@")[-1].replace(">", "").strip() if "@" in from_addr else ""
            ret_domain = return_path.split("@")[-1].replace(">", "").strip() if "@" in return_path else ""
            if from_domain and ret_domain and from_domain.lower() != ret_domain.lower():
                mismatches.append(f"Domain mismatch: Header From ({from_domain}) differs from Envelope Return-Path ({ret_domain})")

        risk_score = 0
        if spf_status == "FAIL": risk_score += 35
        if dkim_status == "FAIL": risk_score += 25
        if dmarc_status == "FAIL": risk_score += 30
        if mismatches: risk_score += 30

        verdict = "LEGITIMATE" if risk_score < 30 else ("SUSPICIOUS" if risk_score < 60 else "PHISHING LIKELY")

        return {
            "from": from_addr,
            "return_path": return_path,
            "reply_to": reply_to,
            "subject": subject,
            "spf": spf_status,
            "dkim": dkim_status,
            "dmarc": dmarc_status,
            "mismatches": mismatches,
            "risk_score": min(100, risk_score),
            "verdict": verdict,
        }

    @staticmethod
    def extract_safe_urls(text: str) -> List[str]:
        """Extracts URLs safely using regex without issuing network requests."""
        url_pattern = r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'
        matches = re.findall(url_pattern, text)
        return list(set(matches))
