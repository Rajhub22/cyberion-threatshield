
import pandas as pd

# Load security events
df = pd.read_csv("datasets/windows_security_events.csv")

df["EventID"] = pd.to_numeric(df["EventID"])
df["TimeCreated"] = pd.to_datetime(df["TimeCreated"])

# Keep failed logons
failed_logons = df[df["EventID"] == 4625].copy()

threshold = 5
window = pd.Timedelta(minutes=5)

alerts = []

print("\nCYBERION THREATSHIELD")
print("Time-Based Brute Force Detection")
print("-" * 45)

for ip, events in failed_logons.groupby("IpAddress"):

    events = events.sort_values("TimeCreated")
    times = events["TimeCreated"].tolist()

    detected = False

    for current_time in times:
        window_start = current_time - window

        count = sum(
            window_start <= event_time <= current_time
            for event_time in times
        )

        if count > threshold:
            print(f"[ALERT] Possible brute-force activity!")
            print(f"Source IP: {ip}")
            print(f"Failed attempts: {count}")
            print(f"Detection time: {current_time}")

            alerts.append({
                "Detection": "Possible Brute Force",
                "SourceIP": ip,
                "FailedAttempts": count,
                "DetectionTime": current_time,
                "Severity": "High"
            })

            detected = True
            break

    if not detected:
        print(f"[INFO] {ip}: No brute-force pattern detected")

# Save incident alerts
if alerts:
    alert_df = pd.DataFrame(alerts)
    alert_df.to_csv(
        "incident-reports/bruteforce_alerts.csv",
        index=False
    )
    print("\n[+] Alert report saved successfully!")
else:
    print("\nNo alerts generated.")
