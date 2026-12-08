from datetime import datetime


def parse_log_file(file_path):

    events = []

    with open(file_path, "r") as file:

        for line_number, line in enumerate(file, start=1):

            line = line.strip()

            if not line:
                continue

            try:
                parts = line.split("|")

                if len(parts) != 4:
                    raise ValueError("Invalid log format")

                timestamp = datetime.strptime(
                    parts[0].strip(),
                    "%Y-%m-%d %H:%M:%S"
                )

                username = parts[1].strip()
                ip_address = parts[2].strip()
                status = parts[3].strip().upper()

                if status not in ["SUCCESS", "FAILED"]:
                    raise ValueError("Invalid login status")

                event = {
                    "timestamp": timestamp,
                    "username": username,
                    "ip_address": ip_address,
                    "status": status
                }

                events.append(event)

            except ValueError as error:
                print(f"Error in line {line_number}: {error}")

    return events


if __name__ == "__main__":

    log_file = "sample_logs/auth.log"

    security_events = parse_log_file(log_file)

    print("\n========== MINI-SIEM LOG ANALYSIS ==========\n")

    for event in security_events:

        print(
            f"Time: {event['timestamp']} | "
            f"User: {event['username']} | "
            f"IP: {event['ip_address']} | "
            f"Status: {event['status']}"
        )

    print("\n============================================")
    print("Total Events:", len(security_events))
    print("Failed Logins:", sum(
        1 for event in security_events
        if event["status"] == "FAILED"
    ))
    print("Successful Logins:", sum(
        1 for event in security_events
        if event["status"] == "SUCCESS"
    ))