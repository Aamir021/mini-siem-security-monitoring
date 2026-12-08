from collections import defaultdict
from datetime import timedelta

from log_parser import parse_log_file


# Security detection settings
FAILED_LOGIN_THRESHOLD = 5
TIME_WINDOW_MINUTES = 5


def detect_suspicious_activity(events):

    alerts = []

    # Group failed login events by IP address
    failed_attempts = defaultdict(list)

    for event in events:

        if event["status"] == "FAILED":
            failed_attempts[event["ip_address"]].append(event)

    # Analyze each IP address
    for ip_address, attempts in failed_attempts.items():

        # Sort attempts according to timestamp
        attempts.sort(key=lambda event: event["timestamp"])

        # Check attempts within a five-minute window
        for start_index in range(len(attempts)):

            start_time = attempts[start_index]["timestamp"]

            end_time = start_time + timedelta(
                minutes=TIME_WINDOW_MINUTES
            )

            matching_attempts = [
                event for event in attempts[start_index:]
                if event["timestamp"] <= end_time
            ]

            if len(matching_attempts) >= FAILED_LOGIN_THRESHOLD:

                alert = {
                    "ip_address": ip_address,
                    "attempts": len(matching_attempts),
                    "severity": "HIGH",
                    "message": "Multiple failed login attempts detected",
                    "first_seen": matching_attempts[0]["timestamp"],
                    "last_seen": matching_attempts[-1]["timestamp"]
                }

                alerts.append(alert)

                # Avoid generating duplicate alerts for this IP
                break

    return alerts


# Run this module independently for testing
if __name__ == "__main__":

    log_file = "sample_logs/auth.log"

    events = parse_log_file(log_file)

    detected_alerts = detect_suspicious_activity(events)

    print("\n========== SECURITY ALERTS ==========\n")

    if detected_alerts:

        for alert in detected_alerts:

            print("ALERT DETECTED!")
            print("IP Address:", alert["ip_address"])
            print("Failed Attempts:", alert["attempts"])
            print("Severity:", alert["severity"])
            print("Reason:", alert["message"])
            print("First Seen:", alert["first_seen"])
            print("Last Seen:", alert["last_seen"])
            print("------------------------------------")

    else:
        print("No suspicious activities detected.")

    print("\nTotal Security Alerts:", len(detected_alerts))