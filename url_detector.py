import re
from urllib.parse import urlparse


def analyze_url(url):

    score = 0
    warnings = []

    # Check URL length
    if len(url) > 75:
        score += 1
        warnings.append("URL is very long")

    # Check for @ symbol
    if "@" in url:
        score += 1
        warnings.append("@ symbol found in URL")

    # Check for IP address
    ip_pattern = r"(\d{1,3}\.){3}\d{1,3}"
    if re.search(ip_pattern, url):
        score += 1
        warnings.append("IP address used instead of domain")

    # Extract domain
    parsed_url = urlparse(url)
    domain = parsed_url.netloc

    # Check for hyphen in domain
    if "-" in domain:
        score += 1
        warnings.append("Hyphen detected in domain")

    # Suspicious keywords
    keywords = ["login", "verify", "account", "bank", "update", "secure"]

    for word in keywords:
        if word in url.lower():
            score += 1
            warnings.append(f"Suspicious keyword detected: {word}")

    # HTTPS check
    if not url.startswith("https"):
        score += 1
        warnings.append("Website does not use HTTPS")

    # Subdomain analysis
    subdomains = domain.split(".")

    if len(subdomains) > 3:
        score += 1
        warnings.append("Too many subdomains detected")

    return score, warnings


def main():

    print("=== Phishing URL Detection Tool ===")

    url = input("Enter URL to analyze: ")

    score, warnings = analyze_url(url)

    print("\nAnalysis Result")
    print("----------------")

    # Risk classification
    if score <= 1:
        risk = "Low Risk"
    elif score <= 3:
        risk = "Medium Risk"
    else:
        risk = "High Risk"

    if score == 0:
        print("URL appears safe")
    else:
        print("⚠ Potential phishing indicators detected")

    print("\nRisk Score:", score)
    print("Risk Level:", risk)

    print("\nWarnings:")

    for warning in warnings:
        print("-", warning)


if __name__ == "__main__":
    main()