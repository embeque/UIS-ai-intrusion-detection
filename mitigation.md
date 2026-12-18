# Mitigation Plan and Security Policy

**Project:** AI-Powered Intrusion Detection System (Group 7)
**Course:** Information Security 3(2-1), BS Data Science, MNSUAM
**Dataset:** CIC-IDS2017 (Monday, Tuesday, Friday-afternoon files)

## 1. Purpose and Scope

This document explains what an analyst should do when the IDS raises an alert, and the rules under which the system should be used. The system classifies network flows into three classes: **Normal**, **Brute-force**, and **DDoS**.

The IDS is a **detection and decision-support tool**. It never blocks traffic, changes firewall rules, or locks accounts by itself. All mitigation steps below are recommendations that a human analyst carries out after checking the alert.

## 2. How Alerts Are Produced

- The saved XGBoost model (default) or Random Forest classifies each flow using 45 selected features.
- Each alert shows the predicted class, the model confidence, and flow indicators such as destination port, flow duration, and packets per second.
- Every alert is worded as "not confirmed". The analyst must review the flow indicators before acting.

## 3. General Alert-Handling Steps

These steps apply to every alert, whatever the class.

1. **Verify.** Check the flow indicators and compare them with your own logs (firewall, server, authentication). Treat the alert as a lead, not as proof.
2. **Contain.** If the alert is confirmed, apply the class-specific action from Section 4.
3. **Record.** Note the time, the predicted class, the confidence, the indicators, and the action taken.
4. **Review.** Afterwards, check whether the action worked and whether the alert was a false positive. Keep false positives on record, since they show where the model is weak.

## 4. Mitigation Playbooks by Class

| Class | What it looks like in the data | Recommended actions |
| --- | --- | --- |
| **DDoS** | In CIC-IDS2017, DDoS flows mainly target HTTP (port 80) with high packet rates. | Confirm the traffic spike in your own logs. Apply rate limiting or throttling. Use upstream filtering (for example a CDN or scrubbing service) and firewall rules. Contact the ISP if the attack continues. |
| **Brute-force** | In CIC-IDS2017, brute-force flows target FTP (port 21) and SSH (port 22) with many repeated login attempts. | Apply account lockout or throttling after repeated failures. Require multi-factor authentication. Monitor authentication logs. Restrict the service by IP or behind a VPN. Prefer key-based SSH over passwords. |
| **Normal** | Traffic the model considers benign. | No action. The flow stays in the traffic overview. |
| **Suspected false positive** | An alert whose indicators look ordinary, or that does not match your logs. | Do not act on the alert alone. Log it as a false positive and keep the example for review. |

The system has no source IP column, so it cannot name which address to block. The analyst must find the source in their own logs.

## 5. Security Policy

### 5.1 Human oversight

- The IDS assists analysts and does not replace them.
- No automatic blocking or response is performed by this system.
- Alerts with low model confidence deserve extra review. The exact review threshold is for the organization to decide.

### 5.2 Data handling

- Input CSV files are processed locally and are not sent to any outside service.
- Raw and processed datasets stay out of the public repository (`/data/raw/` and `data/processed/ids_processed.csv` are ignored by Git).
- The dashboard loads the saved model and does not retrain it.

### 5.3 Model and artifact integrity

- The saved model, the selected feature list, and the model metadata are kept under version control in the `models/` folder.
- The detector refuses to run if a required column is missing or if a row has non-numeric, missing, or infinite values, so bad input cannot silently produce a wrong prediction.
- A model should be re-evaluated on held-out data before it replaces the current one.

### 5.4 Access and reporting

- Only authorized team members and analysts should use the dashboard.
- Confirmed incidents and model mistakes should be written down and reported to the responsible person (in this project, the group and the course instructor).

## 6. Limitations

- The model was trained on lab-generated CIC-IDS2017 data, which may not match real production traffic.
- It knows only three classes. An unknown or new attack type may be wrongly labeled as Normal or as one of the known attacks.
- Brute-force is only about 0.8% of the cleaned data, so its scores come from a small number of examples.
- Exact duplicates were removed, but near-duplicate flows from the same attack sessions remain and may make the test scores look better than real-world performance.
- The CSV files used have no source IP or timestamp columns, so per-IP analysis and time-based splitting were not possible.
- The system works on offline CSV files. Live capture is not part of the delivered system.
- Even the best model made some mistakes on the test set (XGBoost: 6 false positives out of 151,224 normal flows). This is why human review stays in the process.

## 7. Summary

The IDS detects and explains. The analyst verifies and acts. Each class has a short playbook, every alert is checked before any action, and the limitations above are stated openly.
