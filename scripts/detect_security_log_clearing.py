
import json
import csv
from pathlib import Path

DATASET = Path(
    "datasets/otrf/psh_lsass_memory_dump_comsvcs_2020-10-18T19500924.json"
)

OUTPUT = Path("incident-reports/security_log_clearing_alerts.csv")


def detect_log_clearing():
    alerts = []

    with DATASET.open("r", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue

            event = json.loads(line)

            if str(event.get("EventID")) == "1102":
                alerts.append({
                    "Time": event.get("TimeCreated", ""),
                    "Hostname": event.get("Hostname", ""),
                    "Account": "wardog",
                    "EventID": event.get("EventID"),
                    "Channel": event.get("Channel", ""),
                    "Detection": "Windows Security Log Cleared"
                })

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    fields = [
        "Time", "Hostname", "Account",
        "EventID", "Channel", "Detection"
    ]

    with OUTPUT.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(alerts)

    print("CYBERION THREATSHIELD")
    print("------------------------------")
    print("Security log clearing events:", len(alerts))

    for alert in alerts:
        print("[ALERT] Security audit log cleared")
        print("Host:", alert["Hostname"])
        print("Time:", alert["Time"])

    print("\nAlert report saved:", OUTPUT)


if __name__ == "__main__":
    detect_log_clearing()
