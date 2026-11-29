# AyuraSync

**AI-powered student schedule manager** with cloud sync, personal Groq AI coaching, time-blocked checklists, and native alarms.

AyuraSync runs on a **cloud-served architecture**: both the Windows desktop app and Android app stay lightweight by loading the live interface directly from Cloudflare's edge. Every time a new feature or UI improvement ships to the cloud, your installed PC and Android apps update automatically on next launch—no reinstall required.

* **Live Web App:** [https://ayurasync.ayura.workers.dev](https://ayurasync.ayura.workers.dev)
* **Downloads (Windows & Android):** [GitHub Releases](https://github.com/Ayura-Works/AyuraSync/releases)

---

## Features

* **AI Study Coach (Bring Your Own Key):** Describe your syllabus, deadlines, or available hours and generate balanced Pomodoro-style schedules using Groq's `GPT-OSS 120B` or `GPT-OSS 20B` models.
* **Cross-Device Cloud Sync:** Schedules sync instantly across Windows, Android, and web browsers via Cloudflare D1.
* **Custom Student Categories:** Color-coded blocks for `Study`, `Revision`, `Practice`, `Exam Prep`, `Project`, `Group Discussion`, `Model Making`, `Gaming`, and `Break`.
* **Multi-Layer Alarms & Timers:** Native Android background notifications (10-minute heads-up + exact start alert), Android Clock intent shortcuts, in-app Web Audio chimes, and `.ics` calendar export.
* **Private Per-User API Keys:** Every user adds their own free Groq API key. Keys are encrypted with AES-GCM on the server before storage and are never shared across accounts.

---

## Download & Installation

### Windows PC (Standalone `.exe`)

AyuraSync for Windows is a lightweight, single-file executable powered by Windows' built-in Edge WebView2—no installer or background bloatware required.

1. Open the [**Releases**](https://github.com/Ayura-Works/AyuraSync/releases) page and download **`AyuraSync.exe`** from the latest release.
2. Move `AyuraSync.exe` wherever you want (Desktop, Documents, or a dedicated folder) and double-click it to launch.
3. If **Windows Defender SmartScreen** shows *"Windows protected your PC"* (common for unsigned open-source builds), click **More info** → **Run anyway**.
4. Your login session stays saved automatically across restarts.

> **Requirements:** Windows 10 or Windows 11 (Edge WebView2 Runtime is pre-installed on Windows 11). An internet connection is required to sync your schedule from the cloud.

---

### Android (`.apk`)

1. Open the [**Releases**](https://github.com/Ayura-Works/AyuraSync/releases) page on your phone and download the latest **`AyuraSync.apk`** (or unzip `app-debug.apk` if downloading from GitHub Actions artifacts).
2. Tap the downloaded `.apk` file to install it.
   * If prompted, enable **Install unknown apps** for your browser or file manager.
   * If Google Play Protect shows a warning for an unrecognized developer, tap **More details** → **Install anyway**.
3. Open **AyuraSync** and tap **Allow** when asked for notification permissions.
4. **Recommended for reliable background alarms:** Open Android **Settings → Apps → AyuraSync**:
   * Enable **Alarms & reminders → Allow setting alarms and reminders** (Android 12+).
   * Set **Battery** to **Unrestricted** (or **No restrictions**) so Android does not delay notifications when the app is closed.

---

### Web Browser (No Install)

Open [https://ayurasync.ayura.workers.dev](https://ayurasync.ayura.workers.dev) on any phone, tablet, or computer. On mobile Chrome or Safari, you can also tap **Add to Home screen** / **Install app** to run it fullscreen.

---

## Account Guide: Sign Up, OTP & Passwords

AyuraSync uses email verification with a **6-digit One-Time Password (OTP)** to protect account creation and password changes.

### Creating a New Account

1. Open AyuraSync, enter your email address, and click **Continue**.
2. AyuraSync checks whether your email is already registered. Because it is a new account, a **6-digit OTP** is emailed to your inbox automatically.
3. Enter the **6-digit OTP**, type a new password (**minimum 8 characters**), confirm it, and click **Verify OTP & Save Password**.
4. You are signed in immediately and synced across devices.

### Signing In (Existing Account)

1. Enter your registered email address and click **Continue**.
2. Enter your password and click **Sign In**.

### Forgot Password

1. On the login screen, enter your registered email address and click **Continue**.
2. On the password screen, click **Forgot / Change Password (via OTP)**.
3. Check your email for the **6-digit OTP**.
4. Enter the OTP along with your new password (at least 8 characters) and click **Verify OTP & Save Password**.
5. For security, resetting your password automatically signs out older sessions on other devices.

### Changing Your Password (While Logged In)

1. Click **Change Password** in the top navigation bar.
2. AyuraSync sends a **6-digit OTP** to your account email.
3. Enter the OTP, enter and confirm your new password, and click **Verify OTP & Save Password**.
4. To cancel without changing your password, click the **`×`** button in the top-right corner, click **← Back to Schedule**, or press `Esc`.

> **Not seeing the OTP email?**
> * Check your **Spam / Junk** or **Promotions** folder (especially on your first verification email).
> * Each OTP expires after **10 minutes** and allows up to **5 attempts**. If it expires, click **Use a different email** or **Forgot / Change Password (via OTP)** to request a fresh code.

---

## How to Get & Add Your Personal Groq API Key

AyuraSync uses your own free Groq API key to power the AI Study Coach. Your key belongs strictly to your account—it is encrypted using **AES-GCM** on Cloudflare Workers before being stored in the database and is never returned to the browser or shared with other users.

### Step 1: Create a Free Groq API Key

1. Go to [https://console.groq.com](https://console.groq.com) and sign in with Google, GitHub, or email.
2. Open [**API Keys**](https://console.groq.com/keys) in the left sidebar (or top navigation).
3. Click **Create API Key**.
4. Give it a name (for example, `AyuraSync`) and click **Submit**.
5. Copy the generated key immediately—it starts with **`gsk_...`**.

### Step 2: Save the Key in AyuraSync

1. Sign in to AyuraSync. First-time users will see the **Configure Your Personal Groq API Key** popup automatically (you can also open it anytime by clicking **API Key** in the top bar).
2. Paste your `gsk_...` key into the field and click **Encrypt & Save**.
3. The dot next to **API Key** in the top bar turns **green**, confirming your AI Study Coach is ready.

*You can rotate or replace your key at any time by clicking **API Key** and saving a new one.*

---

## Quick Usage Guide

* **Generate a Schedule:** Type your goals into the **AI Study Coach** panel (e.g., *"Plan 4 hours of Physics revision and 1 hour of model making starting at 16:00 with 10-minute breaks"*) and click **Plan**. Switch between **GPT-OSS 120B** (best reasoning) and **GPT-OSS 20B** (fastest responses) from the model dropdown.
* **Edit or Add Manually:** Click **+ Add Task** to insert a custom block, check off tasks as you finish them to update your daily progress bar, or use the edit/delete icons on any card.
* **Alarms & Calendar Sync:**
  * On **Android**, saving or generating tasks automatically schedules background notifications (10 minutes prior and at exact start time). Tap the **bell icon** on any task to open Android's Clock app pre-filled with that time.
  * On **PC / iOS**, click **Sync Alarms (.ics)** in the top bar to import the whole day with built-in alerts into your calendar app, or click **Enable Alerts** / **Test Chime** in the live countdown banner for in-app chimes.

---

## Tech Stack

| Layer | Technology |
| :--- | :--- |
| **Backend & Hosting** | Cloudflare Workers + Static Assets |
| **Database** | Cloudflare D1 (SQLite at the edge) |
| **AI Engine** | Groq API (`openai/gpt-oss-120b`, `openai/gpt-oss-20b`) |
| **Email Verification** | Brevo Transactional Email API |
| **Android App** | Capacitor + `@capacitor/local-notifications` (GitHub Actions CI) |
| **Windows App** | Python `pywebview` (Edge WebView2) + PyInstaller single-file `.exe` |
