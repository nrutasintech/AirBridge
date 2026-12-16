# AirBridge v1.1.0 — Secure Windows-to-iPhone AirPrint Bridge

AirBridge turns any USB or local printer connected to your Windows 10/11 laptop into an **Apple AirPrint** printer for your iPhone or iPad—complete with a **1-click Windows Installer Wizard**, **automatic Wi-Fi reconnection**, and **built-in Wi-Fi security locks**.

## What's New in v1.1.0
- **Real Windows Installer Wizard (`AirBridge-Setup-1.1.0.exe`):** Double-click, click *Next -> Install*, and you're done. Automatically sets up `C:\Program Files\AirBridge`, Desktop/Start Menu icons, Private-network Firewall rules, and automatic Windows startup.
- **Approved Wi-Fi Lock (SSID Protection):** Automatically locks broadcasting to your trusted home/office Wi-Fi network(s). If you connect to a cafe or hotel Wi-Fi, AirBridge automatically goes silent so strangers never see your printer.
- **1-Click Pause / Resume Switch:** Instantly turn AirPrint sharing ON or OFF from the dashboard.
- **50 MB Job Size Cap & Optional iPhone IP Whitelist:** Prevents oversized print spam and lets you restrict printing to specific iPhone IP addresses if desired.
- **Auto-Healing Wi-Fi Recovery:** Automatically re-announces your printer within 5 seconds whenever you toggle Wi-Fi or turn your laptop back on.

---

## How to Build the Installer on GitHub (Takes 2 Minutes)
1. Create a new repository on GitHub and upload all files from this folder (make sure the `.github` folder is included).
2. Click the **Actions** tab at the top of your repository and wait ~1 minute for the green checkmark.
3. Click the finished build and download **`AirBridge-Setup-Wizard`** (which contains `AirBridge-Setup-1.1.0.exe`).
4. *(Optional)* Create a **Release** on GitHub (`v1.1.0`) to automatically attach `AirBridge-Setup-1.1.0.exe` as a direct download link you can share with friends!
