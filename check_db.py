from database import (
    get_recent_login_events,
    get_live_login_summary
)

print("LIVE LOGIN SUMMARY")
print(get_live_login_summary())

print("\nRECENT LOGIN EVENTS")

events = get_recent_login_events(20)

for event in events:
    print(
        event["username"],
        "|",
        event["ip_address"],
        "|",
        event["status"],
        "|",
        event["timestamp"]
    )