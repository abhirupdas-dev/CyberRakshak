def scan_url(url):
    lower = url.lower()
    score = 0
    flags = []

    if not lower.startswith("https://"):
        score = score + 20
        flags.append("Missing HTTPS encryption")

    keywords = ["login", "verify", "kyc", "bank", "urgent", "otp", "upi", "free", "bonus"]
    for word in keywords:
        if word in lower:
            score = score + 10
            flags.append("Suspicious keyword: " + word)

    sqli_patterns = ["' or ", "--", "union select", "1=1", "drop table"]
    for pattern in sqli_patterns:
        if pattern in lower:
            score = score + 25
            flags.append("SQL Injection pattern: " + pattern)

    if score > 100:
        score = 100

    return score, flags

def main():
    print("=== PhishGuard PRO CLI Scanner (Python) ===")
    target = input("Enter URL to analyze: ")
    score, flags = scan_url(target)
    print("\nRisk Score:", score, "/ 100")
    if len(flags) == 0:
        print("Status: Likely Safe")
    else:
        print("Flags Detected:")
        for f in flags:
            print(" -", f)
    return 0

main()