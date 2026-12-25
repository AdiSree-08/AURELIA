
from modules.analyzer import analyze_email


# Sample email for testing
sample_email = """
Dear Customer,

Your account has been suspended.
Please verify your password and OTP immediately.

Visit https://example.com to review your account.

Thank you,
Customer Support
"""


# Run the analyzer
result = analyze_email(sample_email)


# Display the results
print("\nAURELIA EMAIL ANALYSIS")
print("=" * 40)

print("Risk Classification:", result["risk"])
print("Total Indicators:", result["total_indicators"])

print("\nDetected Indicators:")

for item in result["indicators"]:
    print(
        f"- [{item['severity']}] "
        f"{item['category']}: {item['indicator']}"
    )
