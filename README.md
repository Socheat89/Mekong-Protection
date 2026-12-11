# 🛡️ Mekong Protection Bot

**Telegram Bot ការពារសុវត្ថិភាពគណនី Telegram និង Group (ភាសាខ្មែរ & អង់គ្លេស)**  
A bilingual (Khmer & English) Telegram security bot built with Python (`python-telegram-bot`) to protect personal Telegram accounts from phishing/malware and automatically defend Telegram groups.

---

## ✨ មុខងារសំខាន់ៗ (Key Features)

### 1. ការពារគណនីស្វ័យប្រវត្តិសម្រាប់អ្នកប្រើប្រាស់គ្រប់គ្នា (Chat Automation / Telegram Business — Multi-User Auto-Shield) ⭐
> **មិនចាំបាច់ Login Session ឬ API ID ទេ!** អ្នកប្រើប្រាស់គ្រប់គ្នាគ្រាន់តែបន្ថែម `@BotUsername` របស់អ្នកចូលក្នុង **Telegram → Chat Automation** គឺទទួលបានការការពារប្រអប់សារឯកជន (Inbox) ដោយស្វ័យប្រវត្តិ 24/7៖
- **🗑️ លុបឯកសារ Hack និងលីង Phishing ដោយស្វ័យប្រវត្តិ (`deleteBusinessMessages`)៖** ពេលមានគេផ្ញើ `.apk`, `.exe`, `photo.jpg.apk`, ឯកសារក្លែងឈ្មោះ Unicode RLO, លីង Phishing ឬសារបោកយក OTP មកប្រអប់សាររបស់អ្នកប្រើ — Bot នឹងលុបចោលភ្លាមៗ និងផ្ញើសារព្រមានផ្ទាល់ទៅម្ចាស់គណនី!
- **⚙️ ផ្ទាំងគ្រប់គ្រងផ្ទាល់ខ្លួន (`/shield`)៖** អ្នកប្រើម្នាក់ៗអាចបើក/បិទ Auto-Delete និងមើលចំនួនការគំរាមកំហែងដែលបានទប់ស្កាត់។
- **🔒 សុវត្ថិភាព 100% តាម Telegram Bot API ផ្លូវការ៖** មិនលុបសារដែលម្ចាស់គណនីផ្ញើចេញខ្លួនឯងឡើយ។

### 2. ការពារគណនីផ្ទាល់ខ្លួនដោយដៃ (Personal Account Protection — DM)
- **🔍 ស្កេនលីង Phishing ដោយស្វ័យប្រវត្តិ (`/scan` ឬ Forward សារ):**
  - ចាប់លីងក្លែងបន្លំ Telegram (`telegram-verify.*`, typosquatting), ធនាគារក្នុងស្រុក (ABA, ACLEDA, Wing, Bakong lookalikes), Punycode (`xn--`), IP-address URLs, `@` URL spoofing, និងលីងបង្រួម (`bit.ly`, `tinyurl.com` ជាមួយ safe redirect expansion)។
  - គាំទ្រការភ្ជាប់ **VirusTotal API v3** និង **Google Safe Browsing v4** បន្ថែម (Optional)។
- **📎 ស្កេនឯកសារ/APK គ្រោះថ្នាក់:**
  - ចាប់ឯកសារ `.apk`, `.exe`, `.scr`, `.bat`, ការបន្លំកន្ទុយឯកសារពីរជាន់ (`photo.jpg.apk`), ការបន្លំអក្សរបញ្ច្រាស Unicode (`RLO`), MIME type mismatch និងពិនិត្យ SHA-256 លើ VirusTotal។
- **🔐 ត្រួតពិនិត្យសុវត្ថិភាពគណនី (`/audit`):**
  - សំណួរវាយតម្លៃ 7 ចំណុច (2FA Cloud Password, Recovery Email, Active Sessions, Phone Privacy, Passcode Lock, Group Invites, OTP/APK Awareness) គណនាពិន្ទុ 0–100 និងផ្ដល់ការណែនាំផ្ទាល់ខ្លួន។
- **🚨 វិធីសង្គ្រោះបន្ទាន់ (`/emergency`):**
  - ណែនាំជំហានដោះស្រាយក្នុង 60 វិនាទី ប្រសិនបើច្រឡំចុចលីង Phishing, ប្រាប់លេខកូដ OTP ឬដំឡើងឯកសារ `.apk`។
- **🕵️ បញ្ជីជនបោកប្រាស់ (`/check`, `/report`):**
  - ស្វែងរក និងរាយការណ៍គណនី Username, ID ឬ Domain បោកប្រាស់ (រួមទាំងពិនិត្យស្វ័យប្រវត្តិពេល Forward សារមក Bot)។

### 2. ការពារគណនីផ្ទាល់ខ្លួនដោយស្វ័យប្រវត្តិ (Personal Account Auto-Shield — `guardian/`)
> ប្រើ **MTProto (Telethon)** ភ្ជាប់ផ្ទាល់ជាមួយគណនី Telegram ផ្ទាល់ខ្លួនរបស់អ្នក ដើម្បីការពារប្រអប់សារឯកជន (Inbox) 24/7 ដោយមិនចាំបាច់ Forward សារមក Bot ដោយដៃ!
- **🗑️ លុបឯកសារ Hack និងលីង Phishing ដោយស្វ័យប្រវត្តិ៖** ពេលមានគេផ្ញើ `.apk`, `.exe`, `photo.jpg.apk`, លីង Phishing ឬសារបោកយក OTP មកប្រអប់សារអ្នក ប្រព័ន្ធនឹង **លុបសារនោះចោលភ្លាមៗ** មុនពេលអ្នកច្រឡំចុច។
- **🚨 ព្រមានភ្លាមៗ (Auto Alert)៖** ផ្ញើសារព្រមានចូល **Saved Messages** និងតាម **Mekong Protection Bot** (រួមទាំងបញ្ជាក់បើអ្នកផ្ញើជា Contact ព្រោះគណនីមិត្តភក្តិអ្នកអាចត្រូវគេ Hack!)។
- **🚫 Auto-Block ជនប្លែកមុខ (Optional)៖** បើក `GUARDIAN_AUTO_BLOCK_STRANGERS=true` ដើម្បី Block ជនមិនស្គាល់មុខដែលផ្ញើឯកសារ Hack ដោយស្វ័យប្រវត្តិ (មិន Block មិត្តភក្តិក្នុង Contact ទេ)។
- **🔐 តាមដានការ Login ថ្មី (Active Session Monitor)៖** ជូនដំណឹងភ្លាមៗពេលមានឧបករណ៍ចម្លែក Login ចូលគណនីរបស់អ្នក ឬមានសារពី Telegram (`777000`) ហើយអាចកំណត់ឱ្យ Terminate Session ចម្លែកដោយស្វ័យប្រវត្តិបាន!

### 3. ការពារ Group / Supergroup (Group Shield)
- **🛡️ ផ្ទាំងគ្រប់គ្រងសម្រាប់ Group Admin (`/protect`):**
  - បើក/បិទ៖ លុបលីង Phishing, ប្លុកឯកសារ APK/EXE, ចាប់ជនក្លែងបន្លំឈ្មោះ Admin (រួមទាំងអក្សរ Homoglyph ដូច Cyrillic), និងទប់ស្កាត់សារបោកយក OTP/Vote Scam។
  - កំណត់វិធានការ៖ `លុបសារ + ព្រមាន`, `លុបសារ + Mute 1 ម៉ោង`, ឬ `លុបសារ + Ban`។
  - គ្រប់គ្រង Domain ដែលអនុញ្ញាតតាម `/whitelist add|remove|list`។

---

## 🚀 របៀបដំឡើង និងដំណើរការ (Setup & Run)

### 1. បង្កើត Bot Token & បើក Business Mode ក្នុង `@BotFather`
1. បើក Telegram ហើយស្វែងរក **`@BotFather`**
2. វាយ `/newbot` ហើយដាក់ឈ្មោះ និង Username ឱ្យ Bot របស់អ្នក → ចម្លង **Bot Token**
3. **សំខាន់សម្រាប់ Chat Automation (អនុញ្ញាតឱ្យគេប្រើក្នុង Chat Automation):**  
   នៅក្នុង `@BotFather` វាយ `/mybots` → ជ្រើស Bot របស់អ្នក → **Bot Settings → Business Mode → Turn on** ⭐
4. **សំខាន់សម្រាប់ការពារ Group:**  
   នៅក្នុង `@BotFather` វាយ `/mybots` → ជ្រើស Bot របស់អ្នក → **Bot Settings → Group Privacy → Turn off**

### 2. កំណត់ `.env`
ចម្លង `.env.example` ទៅជា `.env` ហើយបំពេញ `BOT_TOKEN`៖

```powershell
Copy-Item .env.example .env
```

បើក `.env` ហើយបំពេញ៖
```env
BOT_TOKEN=123456789:ABCDefGhIjKlMnOpQrStUvWxYz
ADMIN_IDS=your_telegram_user_id
DEFAULT_LANG=km
```
*(Optional)* អ្នកអាចបន្ថែម `VIRUSTOTAL_API_KEY` (ឥតគិតថ្លៃពី virustotal.com) ឬ `GOOGLE_SAFE_BROWSING_KEY` ដើម្បីបង្កើនសមត្ថភាពស្កេន Cloud។

### 3. ដំណើរការ Bot (Windows PowerShell)
```powershell
.\.venv\Scripts\python.exe -m bot.main
```

### 3B. ដំណើរការ Personal Account Auto-Shield (លុបឯកសារ Hack & ព្រមានស្វ័យប្រវត្តិក្នុង DM)
1. ចូលទៅ https://my.telegram.org → **API development tools** ដើម្បីយក `TELEGRAM_API_ID` និង `TELEGRAM_API_HASH`
2. បញ្ចូល `TELEGRAM_API_ID` និង `TELEGRAM_API_HASH` ក្នុង `.env`
3. ដំណើរការ Login ម្ដងដើម្បីបង្កើត `TELEGRAM_SESSION_STRING` *(កុំចែករំលែក ឬ Push ទៅ GitHub ជាដាច់ខាត!)*៖
   ```powershell
   .\.venv\Scripts\python.exe -m guardian.login
   ```
4. យក `TELEGRAM_SESSION_STRING` និង `OWNER_CHAT_ID` ដាក់ក្នុង `.env` ហើយចាប់ផ្ដើម Auto-Shield៖
   ```powershell
   .\.venv\Scripts\python.exe -m guardian.main
   ```

### 4. ដំណើរការ Unit Tests
```powershell
.\.venv\Scripts\pytest.exe -v
```

---

## ☁️ របៀប Host Bot ភ្ជាប់ជាមួយ GitHub (Free / Auto-Deploy)

> **ចំណាំសំខាន់៖** **GitHub Pages** គាំទ្រតែគេហទំព័រ Static (HTML/CSS/JS) ប៉ុណ្ណោះ មិនអាចដំណើរការ Python Bot 24/7 បានទេ។ វិធីល្អបំផុតគឺភ្ជាប់ GitHub Repo នេះ (`Socheat89/Mekong-Protection`) ទៅកាន់ Cloud Hosting ដែល **Auto-Deploy រាល់ពេលអ្នក `git push`**!

### ជម្រើសទី 1៖ Render.com (ឥតគិតថ្លៃ + ដំណើរការទាំង Bot និង Personal Auto-Shield ក្នុង Service តែមួយ!)
1. *(ប្រសិនបើចង់បើក Auto-Delete ឯកសារ Hack ក្នុងប្រអប់សារផ្ទាល់ខ្លួន)* ដំណើរការ `.\.venv\Scripts\python.exe -m guardian.login` លើកុំព្យូទ័រអ្នកម្ដង ដើម្បីទទួលបាន `TELEGRAM_SESSION_STRING` និង `OWNER_CHAT_ID`។
2. ចូលទៅ [render.com](https://render.com) → Sign in ដោយប្រើ **GitHub**
3. ចុច **New + → Blueprint** រួចជ្រើស Repository **`Socheat89/Mekong-Protection`** (Render នឹងអាន `render.yaml` និងដំណើរការ `python -m bot.render_server` ដោយស្វ័យប្រវត្តិ)
4. បំពេញ Environment Variables៖
   - **សម្រាប់ Bot & Group Shield:** `BOT_TOKEN` (ពី `@BotFather`), `ADMIN_IDS` *(optional)*
   - **សម្រាប់ Personal Auto-Shield (លុបឯកសារ Hack & ព្រមានស្វ័យប្រវត្តិក្នុង DM):** `TELEGRAM_API_ID`, `TELEGRAM_API_HASH`, `TELEGRAM_SESSION_STRING`, `OWNER_CHAT_ID`
   - **Optional Cloud Scan:** `VIRUSTOTAL_API_KEY`
5. ចុច **Apply / Deploy** — Render នឹងកំណត់ `RENDER_EXTERNAL_URL` និង `PORT` ស្វ័យប្រវត្តិ ហើយបើក Endpoint `/health` និង `/webhook` ភ្លាមៗ!
6. 💡 **គន្លឹះឱ្យ Render Free ដំណើរការ 24/7 មិន Sleep:** Render Free Tier នឹង Sleep ក្រោយ 15 នាទីបើគ្មាន HTTP request។ អ្នកអាចប្រើ [cron-job.org](https://cron-job.org) ឬ [uptimerobot.com](https://uptimerobot.com) (ឥតគិតថ្លៃ) ឱ្យ Ping `https://<your-service>.onrender.com/health` រៀងរាល់ 10 នាទីម្ដង!

### ជម្រើសទី 2៖ Railway / Koyeb / Docker VPS
- **Railway / Koyeb:** ភ្ជាប់ GitHub Repo `Socheat89/Mekong-Protection` → កំណត់ `BOT_TOKEN` → Deploy ដោយប្រើ `Dockerfile` ឬ `Procfile` (polling mode បើមិនកំណត់ `WEBHOOK_URL`, ឬ webhook mode បើកំណត់ `WEBHOOK_URL`)។
- **Docker (VPS ផ្ទាល់ខ្លួន):**
  ```bash
  docker build -t mekong-protection .
  docker run -d --name mekong-bot --restart unless-stopped --env-file .env -v $(pwd)/data:/app/data mekong-protection
  ```

### ✅ GitHub Actions CI
រាល់ពេលអ្នក `git push` ទៅ `main`, GitHub Actions (`.github/workflows/ci.yml`) នឹងដំណើរការ `pytest` និងពិនិត្យកូដ Bot ដោយស្វ័យប្រវត្តិ។
