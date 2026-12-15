
# OTRF Security Dataset — Source and Provenance

## Dataset information

- **Project:** OTRF Security-Datasets
- **Repository:** https://github.com/OTRF/Security-Datasets
- **Dataset category:** Windows
- **Technique area:** Credential Access
- **Dataset file:** psh_lsass_memory_dump_comsvcs_2020-10-18T19500924.json
- **Local format:** Newline-delimited JSON (NDJSON)
- **File size:** 286,839 bytes
- **Records:** 184 valid JSON events

## Telemetry sources

The dataset contains:
- Microsoft-Windows-Security-Auditing
- Microsoft-Windows-Sysmon
- Microsoft-Windows-Eventlog

## Investigation purpose

This dataset was used to investigate suspicious access to the Windows Local Security Authority Subsystem Service (LSASS).

The analysis identified:
- Process access events involving rundll32.exe and lsass.exe.
- A process creation event referencing comsvcs.dll and MiniDump.
- File creation evidence associated with an LSASS dump file.

## Detection work performed

- Developed a Python script to identify Sysmon Event ID 10 events targeting lsass.exe.
- Generated an alert report at `incident-reports/lsass_access_alerts.csv`.
- Created a Sigma rule at `rules/windows_lsass_process_access.yml`.
- Converted the Sigma rule into Splunk SPL.

## Limitations

This is publicly released attack-simulation telemetry, not production client data.

The detection identifies suspicious LSASS access patterns. It does not independently prove that credentials were successfully extracted.

The generated Splunk query was converted successfully but has not been executed in a live Splunk environment.

## Usage

This dataset is used for defensive security analysis, detection engineering, and threat-hunting practice.
