
import json
import csv
from pathlib import Path

DATASET = Path(
    "datasets/otrf/psh_lsass_memory_dump_comsvcs_2020-10-18T19500924.json"
)

OUTPUT = Path("incident-reports/lsass_access_alerts.csv")


def detect_lsass_access():
    alerts = []

    with DATASET.open("r", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue

            event = json.loads(line)

            if (
                str(event.get("EventID")) == "10"
                and "lsass.exe" in str(
                    event.get("TargetImage", "")
                ).lower()
            ):
                alerts.append({
                    "Time": event.get("UtcTime", ""),
                    "SourceProcess": event.get("SourceImage", ""),
                    "TargetProcess": event.get("TargetImage", ""),
                    "GrantedAccess": event.get("GrantedAccess", ""),
                    "Hostname": event.get("Hostname", ""),
                    "Detection": "LSASS Process Access"
                })

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=alerts[0].keys() if alerts else [
            "Time", "SourceProcess", "TargetProcess",
            "GrantedAccess", "Hostname", "Detection"
        ])
        writer.writeheader()
        writer.writerows(alerts)

    print("CYBERION THREATSHIELD")
    print("------------------------------")
    print("LSASS access events detected:", len(alerts))

    for alert in alerts:
        print("[ALERT]", alert["SourceProcess"])
        print("Access mask:", alert["GrantedAccess"])
        print("Time:", alert["Time"])

    print("\nAlert report saved:", OUTPUT)


if __name__ == "__main__":
    detect_lsass_access()
