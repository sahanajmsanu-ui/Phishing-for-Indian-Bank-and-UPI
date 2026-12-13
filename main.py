# PHISHING LINK DETECTOR
# Using Python

import re
import csv
import io
import matplotlib.pyplot as plt
from urllib.parse import urlsplit


# 1. OFFICIAL WEBSITE DETAILS

OFFICIAL = {
    "sbi": ["sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbicard.com"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "axis": ["axisbank.com"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "upi": ["npci.org.in", "bhimupi.org.in"]
}

BRAND_PATTERN = {
    "sbi": r"sbi",
    "hdfc": r"hdfc",
    "icici": r"icici",
    "paytm": r"paytm",
    "phonepe": r"phonepe",
    "axis": r"(?<![a-z])axis",
    "upi": r"(?<![a-z])upi(?![a-z])"
}

KEYWORDS = [
    "kyc", "verify", "update", "login", "secure",
    "blocked", "otp", "reward", "refund", "suspend",
    "confirm"
]

BAD_ENDINGS = [
    ".xyz", ".top", ".tk", ".click", ".online",
    ".site", ".live", ".icu"
]

COLORS = {
    "Safe": "green",
    "Suspicious": "orange",
    "Phishing": "red"
}

records = []


# 2. CHECK OFFICIAL WEBSITE

def is_official(host, domains):

    for domain in domains:

        if host == domain or host.endswith("." + domain):
            return True

    return False


# 3. ANALYZE THE LINK

def analyze(raw):

    if not re.match(r"^https?://", raw, re.I):
        return None

    try:
        url = urlsplit(raw)
        host = url.hostname.lower()

    except (ValueError, AttributeError):
        return None

    if not host:
        return None

    clean = re.sub(r"^www\.", "", host)

    low = raw.lower()

    score = 0
    reasons = []

    # Clue 1: HTTPS check

    if url.scheme.lower() != "https":
        score += 2
        reasons.append("Does not use HTTPS")

    # Clue 2: Long URL

    if len(raw) > 75:
        score += 1
        reasons.append("Link is very long")

    # Clue 3: IP address

    if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
        score += 3
        reasons.append("Uses an IP address instead of a domain name")

    # Clue 4: @ symbol

    if "@" in raw:
        score += 2
        reasons.append("Contains @ symbol")

    # Clue 5: Multiple hyphens

    if host.count("-") >= 2:
        score += 1
        reasons.append("Many hyphens in the domain")

    # Clue 6: Too many subdomains

    if len(clean.split(".")) >= 5:
        score += 1
        reasons.append("Too many sub-domains")

    # Clue 7: Suspicious keywords

    found = []

    for word in KEYWORDS:

        if word in low:
            found.append(word)

    if len(found) > 0:

        score += min(len(found), 3)

        reasons.append(
            "Suspicious words: " + ", ".join(found)
        )

    # Clue 8: Risky domain endings

    for ending in BAD_ENDINGS:

        if host.endswith(ending):

            score += 2

            reasons.append(
                "Risky domain ending " + ending
            )

    # Clue 9: Bank and UPI brand checking

    for brand in BRAND_PATTERN:

        pattern = BRAND_PATTERN[brand]

        if re.search(pattern, low):

            if not is_official(host, OFFICIAL[brand]):

                score += 4

                reasons.append(
                    'Uses the name "' + brand.upper() +
                    '" but is NOT its official website'
                )

                break

    # Classification

    if score >= 6:
        verdict = "Phishing"

    elif score >= 3:
        verdict = "Suspicious"

    else:
        verdict = "Safe"

    percent = min(score * 12, 100)

    return {
        "url": raw,
        "host": clean,
        "score": score,
        "verdict": verdict,
        "reasons": reasons,
        "percent": percent
    }


# 4. DISPLAY RESULT

def show_result(result):

    print("\n------------------------------")
    print("       SCAN RESULT")
    print("------------------------------")

    print("Website:", result["host"])
    print("URL:", result["url"])

    print("Risk Score:", result["score"])

    print("Result:", result["verdict"])

    print("Risk Percentage:", result["percent"], "%")

    print("\nReasons:")

    if result["reasons"]:

        for reason in result["reasons"]:
            print("-", reason)

    else:
        print("No warning signs found.")

    print("------------------------------")


# 5. BAR CHART

def draw_bar_chart():

    data = records[-8:]

    if not data:
        return

    hosts = [r["host"][:10] for r in data]

    scores = [r["score"] for r in data]

    colors = [COLORS[r["verdict"]] for r in data]

    plt.figure(figsize=(9, 5))

    bars = plt.bar(
        hosts,
        scores,
        color=colors
    )

    plt.title("Risk Score of Each Link")

    plt.xlabel("Website")

    plt.ylabel("Risk Score")

    plt.bar_label(bars)

    plt.grid(axis="y")

    plt.tight_layout()

    plt.show()


# 6. PIE CHART

def draw_pie_chart():

    labels = ["Safe", "Suspicious", "Phishing"]

    counts = []

    for label in labels:

        count = sum(
            1 for r in records
            if r["verdict"] == label
        )

        counts.append(count)

    if sum(counts) == 0:
        return

    plt.figure(figsize=(7, 6))

    plt.pie(
        counts,
        labels=labels,
        colors=[COLORS[x] for x in labels],
        autopct="%1.1f%%",
        startangle=90
    )

    plt.title("Overall Phishing Detection Results")

    plt.show()


# 7. DISPLAY HISTORY

def show_history():

    print("\n========== SCAN HISTORY ==========")

    if not records:

        print("No links checked yet.")

        return

    print("{:<5} {:<25} {:<10} {}".format(
        "No.", "Website", "Score", "Result"
    ))

    for i, r in enumerate(records, 1):

        print("{:<5} {:<25} {:<10} {}".format(
            i,
            r["host"][:24],
            r["score"],
            r["verdict"]
        ))


# 8. GENERATE REPORT

def render_report():

    print("\n========== REPORT SUMMARY ==========")

    print("Total Links:", len(records))

    for label in ["Safe", "Suspicious", "Phishing"]:

        count = sum(
            1 for r in records
            if r["verdict"] == label
        )

        print(label + ":", count)

    print("\n========== DETAILED REPORT ==========")

    for i, r in enumerate(records, 1):

        print("\nLink Number:", i)

        print("URL:", r["url"])

        print("Risk Score:", r["score"])

        print("Result:", r["verdict"])

        print("Reasons:", ", ".join(r["reasons"])
              if r["reasons"] else "No warning signs")

    # CSV report

    output = io.StringIO()

    writer = csv.writer(output)

    writer.writerow([
        "URL", "Score", "Verdict", "Reasons"
    ])

    for r in records:

        writer.writerow([
            r["url"],
            r["score"],
            r["verdict"],
            ", ".join(r["reasons"])
        ])

    print("\n========== CSV REPORT ==========")

    print(output.getvalue())


# 9. MAIN PROGRAM

def main():

    print("===================================")
    print("       PHISHING LINK DETECTOR")
    print("===================================")

    while True:

        raw = input(
            "\nEnter Website Link (or type exit): "
        ).strip()

        if raw.lower() == "exit":
            break

        result = analyze(raw)

        if result is None:

            print(
                "Invalid URL! Enter a full link like "
                "https://example.com"
            )

            continue

        records.append(result)

        show_result(result)

        # Update charts

        draw_bar_chart()

        draw_pie_chart()

    # Final history and report

    show_history()

    render_report()

    print("\nProgram Completed Successfully!")


# RUN THE PROGRAM

main()