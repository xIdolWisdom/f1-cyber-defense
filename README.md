\# 🏎️ F1 Cyber Defense Simulation



A Python-based simulation of how a Formula 1 team can secure and monitor live telemetry data.  

It encrypts communications, verifies message integrity, rate-limits clients, and detects anomalies in driver or sensor data.



---



\## 🚀 Features

\- \*\*Secure Telemetry Gateway\*\* – Receives encrypted TLS data from simulated F1 cars.  

\- \*\*HMAC Authentication\*\* – Each packet is cryptographically signed.  

\- \*\*Rate Limiting\*\* – Stops floods or buggy sensors from overwhelming the system.  

\- \*\*IDS (Intrusion Detection System)\*\* – Detects anomalies, bad signatures, and rate violations.  

\- \*\*Self-signed TLS Certificates\*\* – Full encryption for local development.



---



\## ⚙️ How to Run



Open three PowerShell windows in the project folder and activate your venv in each:



```powershell

.venv\\Scripts\\activate



