import os
import google.generativeai as genai
from dotenv import load_dotenv

load_dotenv()

def analyze_vulnerability(vuln_type, description, url):
    """Use Gemini to explain a vulnerability and suggest a fix."""
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return (
            "AI analysis unavailable — add your GEMINI_API_KEY to .env",
            "Set up Gemini API key to get AI-powered fix suggestions."
        )
    try:
        genai.configure(api_key=api_key)
        model = genai.GenerativeModel("gemini-1.5-flash")

        prompt = ("You are a cybersecurity expert. A vulnerability was found during a security scan.\n\n"
                  "Vulnerability Type: " + vuln_type + "\n"
                  "Affected URL: " + url + "\n"
                  "Description: " + description + "\n\n"
                  "Provide TWO things only:\n"
                  "1. EXPLANATION: A clear 2-3 sentence explanation of what this vulnerability means and why it is dangerous.\n"
                  "2. FIX: Exact code or configuration steps to fix this vulnerability.\n\n"
                  "Format exactly like this:\n"
                  "EXPLANATION: <your explanation here>\n"
                  "FIX: <your fix here>")

        response = model.generate_content(prompt)
        text = response.text

        if "EXPLANATION:" in text and "FIX:" in text:
            parts = text.split("FIX:")
            explanation = parts[0].replace("EXPLANATION:", "").strip()
            fix = parts[1].strip()
        else:
            explanation = text
            fix = "See explanation above for remediation guidance."

        return explanation, fix

    except Exception as e:
        return ("AI analysis error: " + str(e)), "Please check your Gemini API key and try again."


def calculate_risk_score(vulnerabilities):
    if not vulnerabilities:
        return "Clean"
    high   = sum(1 for v in vulnerabilities if v.get("severity") == "High")
    medium = sum(1 for v in vulnerabilities if v.get("severity") == "Medium")
    if high >= 3:   return "Critical"
    if high >= 1:   return "High"
    if medium >= 3: return "High"
    if medium >= 1: return "Medium"
    return "Low"
