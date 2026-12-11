"""Bilingual Khmer (km) and English (en) localization strings."""

from __future__ import annotations

from typing import Any

AUDIT_QUESTIONS: list[dict[str, Any]] = [
    {
        "id": "two_fa",
        "weight": 25,
        "km": "1/7 តើអ្នកបានបើក <b>Two-Step Verification (លេខកូដសម្ងាត់ 2 ជាន់ / Cloud Password)</b> នៅក្នុង Telegram ហើយឬនៅ?",
        "en": "1/7 Have you enabled <b>Two-Step Verification (Cloud Password / 2FA)</b> on Telegram?",
        "tip_km": "🔴 <b>សំខាន់បំផុត!</b> ចូល Settings → Privacy and Security → Two-Step Verification → កំណត់ Password ដ៏រឹងមាំ ដើម្បីការពារកុំឱ្យ Hacker ចូលគណនីទោះបីបានលេខកូដ OTP ក៏ដោយ។",
        "tip_en": "🔴 <b>Critical!</b> Go to Settings → Privacy and Security → Two-Step Verification and set a strong Cloud Password so hackers cannot log in even if they steal your OTP.",
    },
    {
        "id": "recovery_email",
        "weight": 15,
        "km": "2/7 តើអ្នកបានភ្ជាប់ <b>Recovery Email ផ្ទាល់ខ្លួន</b> ដែលមានសុវត្ថិភាពជាមួយ 2FA ហើយឬនៅ?",
        "en": "2/7 Have you added a secure personal <b>Recovery Email</b> to your 2FA settings?",
        "tip_km": "🟠 បន្ថែម Email ផ្ទាល់ខ្លួនក្នុង Two-Step Verification ដើម្បីអាចសង្គ្រោះគណនីវិញប្រសិនបើភ្លេច Password។",
        "tip_en": "🟠 Add a personal Recovery Email inside Two-Step Verification so you won't lose access if you forget your password.",
    },
    {
        "id": "active_sessions",
        "weight": 15,
        "km": "3/7 តើអ្នកបានពិនិត្យ <b>Devices / Active Sessions</b> ក្នុងរយៈពេល 30 ថ្ងៃចុងក្រោយ និងប្រាកដថាគ្មានឧបករណ៍ចម្លែកទេ?",
        "en": "3/7 Have you checked <b>Settings → Devices (Active Sessions)</b> in the last 30 days and confirmed no unknown devices are logged in?",
        "tip_km": "🟠 ចូល Settings → Devices ហើយចុច Terminate រាល់ឧបករណ៍ដែលអ្នកមិនស្គាល់ភ្លាមៗ។",
        "tip_en": "🟠 Go to Settings → Devices and immediately terminate any unfamiliar sessions.",
    },
    {
        "id": "phone_privacy",
        "weight": 15,
        "km": "4/7 តើអ្នកបានលាក់ <b>លេខទូរស័ព្ទ (Phone Number → Nobody)</b> ពីមនុស្សមិនស្គាល់ហើយឬនៅ?",
        "en": "4/7 Have you hidden your <b>Phone Number (Who can see my phone number → Nobody)</b>?",
        "tip_km": "🟡 ចូល Settings → Privacy and Security → Phone Number → ជ្រើសរើស <b>Nobody</b> ដើម្បីការពារការបោកប្រាស់តាមទូរស័ព្ទ និង SIM Swap។",
        "tip_en": "🟡 Set Settings → Privacy and Security → Phone Number → <b>Nobody</b> to prevent targeting and SIM-swap attacks.",
    },
    {
        "id": "passcode_lock",
        "weight": 10,
        "km": "5/7 តើអ្នកបានបើក <b>Passcode Lock / FaceID / Fingerprint</b> សម្រាប់កម្មវិធី Telegram ហើយឬនៅ?",
        "en": "5/7 Have you enabled <b>Passcode Lock / Biometrics</b> on the Telegram app?",
        "tip_km": "🟡 ចូល Settings → Privacy and Security → Passcode Lock ដើម្បីការពារករណីបាត់ទូរស័ព្ទ ឬមានអ្នកដទៃប៉ះទូរស័ព្ទអ្នក។",
        "tip_en": "🟡 Enable Settings → Privacy and Security → Passcode Lock to protect chats if your phone is lost or unlocked.",
    },
    {
        "id": "group_invite_privacy",
        "weight": 10,
        "km": "6/7 តើអ្នកបានកំណត់ <b>Groups & Channels → My Contacts</b> ដើម្បីកុំឱ្យជនបោកប្រាស់ទាញចូល Group ក្លែងក្លាយហើយឬនៅ?",
        "en": "6/7 Have you restricted <b>Groups & Channels invites to My Contacts</b> to block scammers from adding you to fake groups?",
        "tip_km": "🟡 ចូល Settings → Privacy and Security → Invites → ជ្រើសរើស <b>My Contacts</b>។",
        "tip_en": "🟡 Set Settings → Privacy and Security → Invites → <b>My Contacts</b>.",
    },
    {
        "id": "no_apk_otp",
        "weight": 10,
        "km": "7/7 តើអ្នកដឹងច្បាស់ថា Telegram <b>មិនដែលសុំលេខកូដ OTP 5 ខ្ទង់</b> និងមិនដែលផ្ញើឯកសារ <code>.apk</code> ឱ្យដំឡើងទេ?",
        "en": "7/7 Do you know that official Telegram <b>never asks for your 5-digit OTP code</b> and never sends <code>.apk</code> files to install?",
        "tip_km": "🔴 កុំផ្ដល់លេខកូដ 5 ខ្ទង់ពី Telegram ឱ្យអ្នកណាទាំងអស់ (សូម្បីមិត្តភក្តិ ឬអ្នកតាំងខ្លួនជា Telegram Support) និងកុំដំឡើងឯកសារ .apk ដែលផ្ញើតាម Chat។",
        "tip_en": "🔴 Never share your 5-digit Telegram login code with anyone (even friends or fake Support), and never install .apk files received in chats.",
    },
]

STRINGS: dict[str, dict[str, str]] = {
    "km": {
        "welcome": (
            "🛡️ <b>សូមស្វាគមន៍មកកាន់ Mekong Protection Bot!</b>\n"
            "ជំនួយការការពារសុវត្ថិភាពគណនី Telegram និង Group របស់អ្នក។\n\n"
            "<b>អ្វីដែលខ្ញុំអាចជួយអ្នកបាន៖</b>\n"
            "🔍 <b>ស្កេនលីង & ឯកសារ៖</b> ផ្ញើ ឬ Forward លីង, ឯកសារ (APK/EXE/PDF) ឬសារគួរឱ្យសង្ស័យមកខ្ញុំផ្ទាល់ ដើម្បីពិនិត្យភ្លាមៗ!\n"
            "🔐 <b>ត្រួតពិនិត្យសុវត្ថិភាពគណនី (Audit)៖</b> វាស់ពិន្ទុសុវត្ថិភាពគណនី 2FA & Privacy\n"
            "🚨 <b>ជំនួយសង្គ្រោះបន្ទាន់៖</b> វិធីដោះស្រាយភ្លាមៗបើច្រឡំចុចលីង ឬសង្ស័យគេ Hack\n"
            "🕵️ <b>ពិនិត្យ & រាយការណ៍ជនបោកប្រាស់៖</b> <code>/check @username</code> ឬ <code>/report</code>\n"
            "🛡️ <b>ការពារ Group៖</b> បន្ថែមខ្ញុំជា Admin ក្នុង Group ហើយប្រើ <code>/protect</code> ដើម្បីលុបលីង Phishing, ឯកសារ APK និងចាប់គណនីក្លែងបន្លំ Admin ដោយស្វ័យប្រវត្តិ!"
        ),
        "help": (
            "📖 <b>បញ្ជីពាក្យបញ្ជា (Commands)</b>\n\n"
            "<b>សម្រាប់ការពារគណនីផ្ទាល់ខ្លួន (DM):</b>\n"
            "• <code>/start</code> — បើកផ្ទាំងមេ\n"
            "• <code>/scan &lt;url&gt;</code> — ស្កេនលីងគួរឱ្យសង្ស័យ (ឬផ្ញើ/Forward សារ/ឯកសារមកផ្ទាល់)\n"
            "• <code>/audit</code> — ពិនិត្យសុវត្ថិភាពគណនី Telegram របស់អ្នក (7 ចំណុច)\n"
            "• <code>/emergency</code> — វិធីសង្គ្រោះគណនីបន្ទាន់ពេលត្រូវគេ Hack ឬច្រឡំចុចលីង\n"
            "• <code>/check &lt;@username | id | domain&gt;</code> — ពិនិត្យក្នុងបញ្ជីជនបោកប្រាស់\n"
            "• <code>/report &lt;@username | domain&gt; &lt;មូលហេតុ&gt;</code> — រាយការណ៍ជនបោកប្រាស់\n"
            "• <code>/lang</code> — ប្ដូរភាសា (ខ្មែរ / English)\n\n"
            "<b>សម្រាប់ការពារ Group (Group Admin):</b>\n"
            "• <code>/protect</code> — បើកផ្ទាំងកំណត់ការការពារ Group\n"
            "• <code>/whitelist add &lt;domain&gt;</code> — អនុញ្ញាត Domain ជាក់លាក់\n"
            "• <code>/whitelist remove &lt;domain&gt;</code> — ដក Domain ចេញពី Whitelist\n"
            "• <code>/whitelist list</code> — មើលបញ្ជី Domain ដែលបានអនុញ្ញាត"
        ),
        "btn_audit": "🔐 ពិនិត្យសុវត្ថិភាពគណនី",
        "btn_emergency": "🚨 សង្គ្រោះបន្ទាន់ (ត្រូវគេ Hack)",
        "btn_scan_tip": "🔍 របៀបស្កេនលីង & ឯកសារ",
        "btn_group_guide": "🛡️ របៀបការពារ Group",
        "btn_chat_auto": "🤖 បើក Auto-Shield (Chat Automation)",
        "btn_switch_lang": "🌐 Switch to English",
        "btn_yes": "✅ បាទ/ចាស ធ្វើហើយ",
        "btn_no": "❌ នៅទេ",
        "btn_back_menu": "🏠 ត្រឡប់ទៅផ្ទាំងមេ",
        "lang_updated": "✅ បានប្ដូរភាសាទៅជា <b>ភាសាខ្មែរ</b> ដោយជោគជ័យ!",
        "scan_tip": (
            "🔍 <b>របៀបស្កេនលីង ឯកសារ ឬសារគួរឱ្យសង្ស័យ៖</b>\n\n"
            "1️⃣ <b>Forward សារ</b> ពីមនុស្សមិនស្គាល់ ឬ Group មកកាន់ Bot នេះផ្ទាល់\n"
            "2️⃣ ឬផ្ញើលីងដូចជា <code>/scan https://example.com</code>\n"
            "3️⃣ ឬផ្ញើឯកសារ (<code>.apk</code>, <code>.exe</code>, <code>.pdf</code>, <code>.zip</code>...) មកឱ្យខ្ញុំពិនិត្យមុនពេលអ្នកបើក!\n\n"
            "💡 <i>Bot នឹងពិនិត្យ Phishing domain, ការក្លែងបន្លំឈ្មោះឯកសារ, ល្បិចបោកយកលេខកូដ OTP និងបញ្ជីជនបោកប្រាស់។</i>"
        ),
        "group_guide": (
            "🛡️ <b>របៀបប្រើប្រាស់មុខងារការពារ Group៖</b>\n\n"
            "1️⃣ បន្ថែម Bot នេះចូលក្នុង Group របស់អ្នក\n"
            "2️⃣ តែងតាំង Bot ជា <b>Admin</b> ដោយផ្ដល់សិទ្ធិ៖\n"
            "   • <code>Delete messages</code> (លុបសារគ្រោះថ្នាក់)\n"
            "   • <code>Ban users</code> (សម្រាប់ Mute ឬ Ban ជនបោកប្រាស់)\n"
            "3️⃣ វាយពាក្យបញ្ជា <code>/protect</code> ក្នុង Group ដើម្បីបើក/បិទមុខងារការពារនីមួយៗ!\n\n"
            "🔒 មុខងារការពារ Group រួមមាន៖ លុបលីង Phishing, ប្លុកឯកសារ APK/EXE គ្រោះថ្នាក់, ចាប់ជនក្លែងបន្លំឈ្មោះ Admin និងទប់ស្កាត់សារបោកយក OTP។"
        ),
        "emergency_guide": (
            "🚨 <b>វិធីសង្គ្រោះគណនី Telegram បន្ទាន់ (ធ្វើភ្លាមក្នុង 60 វិនាទី!)</b>\n\n"
            "<b>ប្រសិនបើអ្នកច្រឡំចុចលីង Phishing, ប្រាប់លេខកូដ OTP ឬដំឡើងឯកសារ .apk៖</b>\n\n"
            "1️⃣ <b>ផ្ដាច់ឧបករណ៍ Hacker ភ្លាមៗ៖</b>\n"
            "   ចូល <code>Settings → Devices → Terminate All Other Sessions</code>\n"
            "   <i>(ចំណាំ៖ បើ Session ថ្មីទើបចូលមិនទាន់គ្រប់ 24 ម៉ោង Telegram អាចមិនទាន់ឱ្យផ្ដាច់ Session ចាស់ទេ ប៉ុន្តែឧបករណ៍ចាស់របស់អ្នកអាចផ្ដាច់ Session ថ្មីបានភ្លាមៗ!)</i>\n\n"
            "2️⃣ <b>បើក ឬប្ដូរ Two-Step Verification (2FA) ភ្លាម៖</b>\n"
            "   ចូល <code>Settings → Privacy and Security → Two-Step Verification</code> ហើយដាក់ Password ថ្មី + Email ផ្ទាល់ខ្លួន។\n\n"
            "3️⃣ <b>ពិនិត្យកម្មវិធីលើទូរស័ព្ទ (បើបានដំឡើង APK)៖</b>\n"
            "   • បិទ Internet/Wi-Fi សិន ហើយលុប App ចម្លែកដែលទើបដំឡើង\n"
            "   • ពិនិត្យ Android Settings → Accessibility & Device Admin Apps ហើយដកសិទ្ធិ App ចម្លែកចេញ\n"
            "   • ស្កេនមេរោគ ឬ Factory Reset បើទូរស័ព្ទដំណើរការខុសប្រក្រតី\n\n"
            "4️⃣ <b>ជូនដំណឹងមិត្តភក្តិ និងក្រុមការងារ៖</b>\n"
            "   ប្រាប់ពួកគេកុំឱ្យផ្ទេរប្រាក់ ឬចុចលីងដែលផ្ញើពីគណនីអ្នក។\n\n"
            "5️⃣ <b>បើគណនីត្រូវគេលួចបាត់ និងដាក់ 2FA ជំនួស៖</b>\n"
            "   ប្រើលេខទូរស័ព្ទដើម Login ហើយជ្រើស <code>Forgot Password → Reset Account</code> (ចំណាំ៖ ការ Reset នឹងលុបទិន្នន័យចាស់ ប៉ុន្តែអ្នកបានលេខទូរស័ព្ទមកគ្រប់គ្រងវិញ)។"
        ),
        "audit_intro": (
            "🔐 <b>ចាប់ផ្ដើមការត្រួតពិនិត្យសុវត្ថិភាពគណនី Telegram (7 សំណួរ)</b>\n"
            "សូមឆ្លើយតាមការពិត ដើម្បីដឹងពិន្ទុសុវត្ថិភាព និងចំណុចដែលត្រូវកែលម្អ៖\n\n"
            "{question}"
        ),
        "audit_result": (
            "🛡️ <b>លទ្ធផលត្រួតពិនិត្យសុវត្ថិភាពគណនីរបស់អ្នក</b>\n\n"
            "📊 ពិន្ទុសុវត្ថិភាព៖ <b>{score}/100</b> — {grade}\n\n"
            "{recommendations}"
        ),
        "audit_grade_high": "🟢 សុវត្ថិភាពល្អណាស់!",
        "audit_grade_mid": "🟡 មធ្យម — គួរពង្រឹងបន្ថែម",
        "audit_grade_low": "🔴 ហានិភ័យខ្ពស់ — ត្រូវកែតម្រូវភ្លាម!",
        "audit_all_good": "✅ អស្ចារ្យ! គណនីរបស់អ្នកបានអនុវត្តវិធានការការពារសំខាន់ៗទាំងអស់ហើយ។ សូមបន្តប្រុងប្រយ័ត្នចំពោះលីង និងឯកសារចម្លែក!",
        "audit_rec_header": "<b>ចំណុចដែលអ្នកគួរកែលម្អភ្លាមៗ៖</b>\n",
        "scan_usage": "ℹ️ ប្រើប្រាស់៖ <code>/scan https://example.com</code> ឬផ្ញើ/Forward លីង ឯកសារ ឬសារមកខ្ញុំផ្ទាល់។",
        "scanning": "🔎 កំពុងស្កេនសុវត្ថិភាព...",
        "risk_safe": "🟢 សុវត្ថិភាព (SAFE)",
        "risk_suspicious": "🟡 គួរឱ្យសង្ស័យ (SUSPICIOUS)",
        "risk_dangerous": "🔴 គ្រោះថ្នាក់ខ្ពស់ (DANGEROUS)",
        "url_report_title": "🔗 <b>លទ្ធផលស្កេនលីង៖</b>",
        "file_report_title": "📎 <b>លទ្ធផលស្កេនឯកសារ៖</b>",
        "scam_msg_title": "⚠️ <b>ការវិភាគសារគួរឱ្យសង្ស័យ៖</b>",
        "no_threat_found": "✅ មិនទាន់រកឃើញសញ្ញាគ្រោះថ្នាក់ច្បាស់លាស់ទេ។ ទោះយ៉ាងណា សូមនៅតែប្រុងប្រយ័ត្នជានិច្ច និងកុំបញ្ចូលលេខកូដ OTP ឬពាក្យសម្ងាត់លើគេហទំព័រមិនស្គាល់!",
        "forwarded_scammer_alert": (
            "🚨 <b>ប្រយ័ត្ន! គណនីដែលអ្នកបាន Forward មានឈ្មោះក្នុងបញ្ជីជនបោកប្រាស់៖</b>\n"
            "• គណនី៖ <code>{value}</code>\n"
            "• ស្ថានភាព៖ {status}\n"
            "• ចំនួនរាយការណ៍៖ {count}\n"
            "• មូលហេតុ៖ {reason}"
        ),
        "check_usage": "ℹ️ ប្រើប្រាស់៖ <code>/check @username</code> ឬ <code>/check domain.com</code> ឬ <code>/check 123456789</code>",
        "check_clean": "✅ មិនមានកំណត់ត្រាបោកប្រាស់សម្រាប់ <code>{target}</code> ក្នុងប្រព័ន្ធនៅឡើយទេ។ សូមនៅតែប្រុងប្រយ័ត្នជានិច្ច!",
        "check_found": (
            "🚨 <b>រកឃើញក្នុងបញ្ជីប្រុងប្រយ័ត្នជនបោកប្រាស់!</b>\n\n"
            "• គោលដៅ៖ <code>{value}</code> ({entity_type})\n"
            "• ស្ថានភាព៖ {status}\n"
            "• ចំនួនរាយការណ៍៖ <b>{count}</b>\n"
            "• មូលហេតុ៖ {reason}"
        ),
        "status_verified": "🔴 បញ្ជាក់ដោយ Admin (Verified Scam)",
        "status_community": "🟡 រាយការណ៍ដោយសហគមន៍ (Community Reported)",
        "report_usage": "ℹ️ ប្រើប្រាស់៖ <code>/report @username លួចគណនីតាមលីង Phishing</code> ឬ <code>/report fake-tg.xyz គេហទំព័របោកប្រាស់</code>",
        "report_saved": (
            "✅ <b>បានកត់ត្រារបាយការណ៍របស់អ្នកហើយ!</b>\n"
            "• គោលដៅ៖ <code>{value}</code>\n"
            "• ចំនួនរាយការណ៍សរុប៖ <b>{count}</b>\n"
            "• មូលហេតុ៖ {reason}\n\n"
            "🙏 អរគុណដែលជួយការពារសហគមន៍ Telegram!"
        ),
        "admin_only": "⛔ ពាក្យបញ្ជានេះសម្រាប់តែ Admin ប៉ុណ្ណោះ។",
        "group_only": "ℹ️ ពាក្យបញ្ជានេះប្រើសម្រាប់តែក្នុង Group ឬ Supergroup ប៉ុណ្ណោះ។",
        "group_welcome": (
            "🛡️ <b>Mekong Protection Bot បានចូលរួមការពារ Group នេះហើយ!</b>\n\n"
            "សូមផ្ដល់សិទ្ធិ <b>Admin (Delete messages & Ban users)</b> ដល់ Bot ដើម្បីដំណើរការការពារស្វ័យប្រវត្តិ។\n"
            "Admin អាចប្រើ <code>/protect</code> ដើម្បីកំណត់មុខងារការពារ។"
        ),
        "group_panel_title": (
            "🛡️ <b>ផ្ទាំងកំណត់ការការពារ Group៖ {title}</b>\n"
            "📊 ការគំរាមកំហែងដែលបានទប់ស្កាត់សរុប៖ <b>{blocked}</b>\n\n"
            "ចុចប៊ូតុងខាងក្រោមដើម្បីបើក/បិទមុខងារការពារ៖"
        ),
        "group_threat_deleted": (
            "🛡️ <b>Mekong Protection — បានលុបសារគ្រោះថ្នាក់!</b>\n\n"
            "👤 អ្នកផ្ញើ៖ {user}\n"
            "⚠️ ប្រភេទ៖ <b>{category}</b>\n"
            "🔎 មូលហេតុ៖ {reason}\n"
            "⚡ វិធានការ៖ {action}"
        ),
        "action_delete_warn": "លុបសារ និងព្រមាន",
        "action_mute": "លុបសារ និងបិទមាត់ (Mute 1 ម៉ោង)",
        "action_ban": "លុបសារ និងដកចេញ (Ban)",
        "whitelist_usage": (
            "ℹ️ ប្រើប្រាស់៖\n"
            "• <code>/whitelist add example.com</code>\n"
            "• <code>/whitelist remove example.com</code>\n"
            "• <code>/whitelist list</code>"
        ),
        "whitelist_added": "✅ បានបន្ថែម <code>{domain}</code> ទៅក្នុង Whitelist របស់ Group ហើយ។",
        "whitelist_removed": "🗑️ បានដក <code>{domain}</code> ចេញពី Whitelist ហើយ។",
        "whitelist_list": "📋 <b>បញ្ជី Domain ដែលអនុញ្ញាតក្នុង Group នេះ៖</b>\n{items}",
        "whitelist_empty": "📋 មិនទាន់មាន Domain ក្នុង Whitelist ទេ។",
        "verify_usage": "ℹ️ ប្រើប្រាស់៖ <code>/verify_scam &lt;@username | domain&gt;</code>",
        "verify_done": "✅ បានបញ្ជាក់ <code>{value}</code> ជា Verified Scam ហើយ។",
        "verify_not_found": "❌ រកមិនឃើញ <code>{value}</code> ក្នុងប្រព័ន្ធទេ។",
        "stats_text": (
            "📊 <b>ស្ថិតិប្រព័ន្ធ Mekong Protection Bot</b>\n\n"
            "👤 អ្នកប្រើប្រាស់សរុប៖ <b>{users}</b>\n"
            "👥 Group កំពុងការពារ៖ <b>{groups}</b>\n"
            "🔎 ការស្កេនសរុប៖ <b>{total_scans}</b>\n"
            "🚨 រកឃើញគ្រោះថ្នាក់ខ្ពស់៖ <b>{dangerous_scans}</b>\n"
            "🕵️ កំណត់ត្រាជនបោកប្រាស់៖ <b>{scam_records}</b> (បញ្ជាក់រួច៖ {verified_scams})"
        ),
        "chat_auto_guide": (
            "🤖 <b>របៀបភ្ជាប់ការពារគណនីស្វ័យប្រវត្តិ (Chat Automation)</b>\n"
            "ការពារប្រអប់សារឯកជន (Inbox) របស់អ្នកដោយស្វ័យប្រវត្តិ 24/7 — ពេលមានគេផ្ញើឯកសារ Hack (<code>.apk</code>/<code>.exe</code>) ឬលីង Phishing Bot នឹង <b>លុបចោលភ្លាមៗ និងផ្ញើសារព្រមានអ្នក</b>!\n\n"
            "<b>វិធីភ្ជាប់ (សម្រាប់អ្នកប្រើ Telegram Premium / Business):</b>\n"
            "1️⃣ ចូល Telegram <code>Settings → Telegram Business → Chatbots / Chat Automation</code>\n"
            "2️⃣ បញ្ចូល Username របស់ Bot នេះ៖ <code>@{bot_username}</code>\n"
            "3️⃣ ជ្រើស <b>All private chats except...</b> (អាច Exclude អ្នកដែលអ្នកទុកចិត្តបាន)\n"
            "4️⃣ <b>សំខាន់៖</b> បើកសិទ្ធិ <b>Delete Messages (Manage Messages)</b> ដើម្បីឱ្យ Bot លុបឯកសារ Hack ដោយស្វ័យប្រវត្តិបាន!\n"
            "5️⃣ ក្រោយភ្ជាប់រួច ប្រើ <code>/shield</code> ដើម្បីគ្រប់គ្រងការការពាររបស់អ្នក។"
        ),
        "biz_connected": (
            "🛡️ <b>បានភ្ជាប់ Chat Automation Auto-Shield ដោយជោគជ័យ!</b>\n\n"
            "• ស្ថានភាពការពារ៖ <b>🟢 កំពុងដំណើរការ 24/7</b>\n"
            "• សិទ្ធិលុបឯកសារ Hack ស្វ័យប្រវត្តិ៖ {delete_perm}\n\n"
            "ប្រើ <code>/shield</code> គ្រប់ពេលដើម្បីបើក/បិទមុខងារការពាររបស់អ្នក។"
        ),
        "biz_perm_ok": "✅ បើករួចរាល់ (Auto-Delete ON)",
        "biz_perm_missing": "⚠️ មិនទាន់ផ្ដល់សិទ្ធិ Delete Messages ទេ (Bot នឹងព្រមានអ្នក តែមិនទាន់អាចលុបស្វ័យប្រវត្តិបានទេ — សូមបើកសិទ្ធិក្នុង Chat Automation)",
        "biz_disconnected": "⏸️ <b>បានផ្ដាច់ Chat Automation Auto-Shield ហើយ។</b> អ្នកអាចភ្ជាប់ឡើងវិញគ្រប់ពេលក្នុង Settings → Chat Automation។",
        "biz_panel_title": (
            "🤖 <b>ផ្ទាំងគ្រប់គ្រង Chat Automation Auto-Shield របស់អ្នក</b>\n\n"
            "• ស្ថានភាពភ្ជាប់៖ {conn_status}\n"
            "• សិទ្ធិលុបសារ (Delete Messages)៖ {delete_perm}\n"
            "• ការគំរាមកំហែងដែលបានទប់ស្កាត់៖ <b>{blocked}</b>\n\n"
            "ចុចប៊ូតុងខាងក្រោមដើម្បីកំណត់ការការពារ៖"
        ),
        "biz_status_on": "🟢 កំពុងភ្ជាប់ (Active)",
        "biz_status_off": "🔴 បានបិទ (Disabled)",
        "biz_threat_alert": (
            "{header}\n\n"
            "👤 អ្នកផ្ញើ៖ {sender}\n"
            "🚨 ប្រភេទគ្រោះថ្នាក់៖ <b>{category}</b> ({score}/100)\n"
            "🎯 គោលដៅ៖ <code>{target}</code>\n"
            "🔎 មូលហេតុ៖\n{reasons}\n\n"
            "⚡ វិធានការ៖ {action}"
        ),
        "biz_alert_header_deleted": "🛡️ <b>Chat Automation Shield — បានលុបសារ/ឯកសារ Hack ដោយស្វ័យប្រវត្តិ!</b>",
        "biz_alert_header_warn": "⚠️ <b>Chat Automation Shield — ព្រមានសារ/ឯកសារគ្រោះថ្នាក់ក្នុងប្រអប់សារអ្នក!</b>",
        "biz_action_deleted": "🗑️ បានលុបចេញពីប្រអប់សាររបស់អ្នកដោយស្វ័យប្រវត្តិ",
        "biz_action_warn_only": "👀 មិនទាន់លុបទេ (សូមកុំចុច ឬដំឡើង!)",
        "biz_action_no_perm": "⚠️ មិនអាចលុបបានទេ (ខ្វះសិទ្ធិ Delete Messages ក្នុង Chat Automation) — សូមលុបដោយដៃ ហើយកុំចុច!",
        "biz_chat_warning": "⚠️ [Mekong Protection] សារ/ឯកសារនេះត្រូវបានរកឃើញថាមានហានិភ័យសុវត្ថិភាព ({category}) និងត្រូវបានដកចេញដើម្បីការពារគណនី។",
    },
    "en": {
        "welcome": (
            "🛡️ <b>Welcome to Mekong Protection Bot!</b>\n"
            "Your Telegram Account & Group Security Shield.\n\n"
            "<b>What I can do for you:</b>\n"
            "🔍 <b>Link & File Scanner:</b> Send or forward any suspicious link, file (APK/EXE/PDF), or message directly here for instant analysis!\n"
            "🔐 <b>Account Security Audit:</b> Measure your Telegram 2FA & Privacy protection score\n"
            "🚨 <b>Emergency Recovery:</b> 60-second action guide if you clicked a phishing link or suspect a hack\n"
            "🕵️ <b>Scam Checker & Reporting:</b> <code>/check @username</code> or <code>/report</code>\n"
            "🛡️ <b>Group Protection:</b> Add me as Group Admin and run <code>/protect</code> to auto-delete phishing links, block dangerous APKs, and catch fake Admin impersonators!"
        ),
        "help": (
            "📖 <b>Available Commands</b>\n\n"
            "<b>Personal Account Protection (DM):</b>\n"
            "• <code>/start</code> — Open main menu\n"
            "• <code>/scan &lt;url&gt;</code> — Scan a URL (or simply send/forward any message, link, or file)\n"
            "• <code>/audit</code> — Interactive 7-step Telegram Account Security Audit\n"
            "• <code>/emergency</code> — Urgent recovery protocol if hacked or phished\n"
            "• <code>/check &lt;@username | id | domain&gt;</code> — Check scammer database\n"
            "• <code>/report &lt;@username | domain&gt; &lt;reason&gt;</code> — Report a scammer or phishing site\n"
            "• <code>/lang</code> — Switch language (Khmer / English)\n\n"
            "<b>Group Protection (Group Admins):</b>\n"
            "• <code>/protect</code> — Open Group Security Control Panel\n"
            "• <code>/whitelist add &lt;domain&gt;</code> — Allow a trusted domain in this group\n"
            "• <code>/whitelist remove &lt;domain&gt;</code> — Remove a domain from whitelist\n"
            "• <code>/whitelist list</code> — Show whitelisted domains"
        ),
        "btn_audit": "🔐 Account Security Audit",
        "btn_emergency": "🚨 Emergency (Hacked Guide)",
        "btn_scan_tip": "🔍 How to Scan Links & Files",
        "btn_group_guide": "🛡️ Group Protection Setup",
        "btn_chat_auto": "🤖 Auto-Shield (Chat Automation)",
        "btn_switch_lang": "🌐 ប្ដូរទៅភាសាខ្មែរ",
        "btn_yes": "✅ Yes, enabled",
        "btn_no": "❌ Not yet",
        "btn_back_menu": "🏠 Back to Menu",
        "lang_updated": "✅ Language switched to <b>English</b>!",
        "scan_tip": (
            "🔍 <b>How to Scan Links, Files, or Suspicious Messages:</b>\n\n"
            "1️⃣ <b>Forward any message</b> from strangers or groups directly to this bot\n"
            "2️⃣ Or run <code>/scan https://example.com</code>\n"
            "3️⃣ Or send a file (<code>.apk</code>, <code>.exe</code>, <code>.pdf</code>, <code>.zip</code>...) here before opening it!\n\n"
            "💡 <i>The bot inspects phishing domains, spoofed file extensions, OTP-theft patterns, and our scam database.</i>"
        ),
        "group_guide": (
            "🛡️ <b>How to Enable Group Protection:</b>\n\n"
            "1️⃣ Add this bot to your Telegram group\n"
            "2️⃣ Promote the bot to <b>Admin</b> with:\n"
            "   • <code>Delete messages</code> (remove threats)\n"
            "   • <code>Ban users</code> (optional mute/ban action)\n"
            "3️⃣ Run <code>/protect</code> inside the group to configure shields!\n\n"
            "🔒 Group shields include: Anti-Phishing Links, Dangerous APK/EXE File Blocker, Fake-Admin Impersonator Detector, and Anti-OTP Scam Filter."
        ),
        "emergency_guide": (
            "🚨 <b>Emergency Telegram Recovery Protocol (Act in 60 Seconds!)</b>\n\n"
            "<b>If you clicked a phishing link, shared an OTP code, or installed an .apk file:</b>\n\n"
            "1️⃣ <b>Kick out the attacker immediately:</b>\n"
            "   Go to <code>Settings → Devices → Terminate All Other Sessions</code>\n"
            "   <i>(Note: Your older trusted device can kick newly logged-in attacker sessions immediately!)</i>\n\n"
            "2️⃣ <b>Enable or change Two-Step Verification (2FA):</b>\n"
            "   Go to <code>Settings → Privacy and Security → Two-Step Verification</code> and set a brand-new strong Cloud Password + Recovery Email.\n\n"
            "3️⃣ <b>Clean your phone (if you installed an APK):</b>\n"
            "   • Turn off Wi-Fi/Mobile Data temporarily and uninstall the unknown app\n"
            "   • Check Android Settings → Accessibility & Device Admin Apps and revoke permissions\n"
            "   • Run a malware scan or Factory Reset if the phone behaves abnormally\n\n"
            "4️⃣ <b>Alert friends & colleagues:</b>\n"
            "   Warn them not to send money or click links sent from your account.\n\n"
            "5️⃣ <b>If locked out by an attacker's 2FA:</b>\n"
            "   Log in with your phone number and select <code>Forgot Password → Reset Account</code> to reclaim your phone number (this wipes old chats but stops the attacker)."
        ),
        "audit_intro": (
            "🔐 <b>Telegram Account Security Audit (7 Questions)</b>\n"
            "Answer honestly to calculate your security score and get tailored fixes:\n\n"
            "{question}"
        ),
        "audit_result": (
            "🛡️ <b>Your Telegram Account Security Report</b>\n\n"
            "📊 Security Score: <b>{score}/100</b> — {grade}\n\n"
            "{recommendations}"
        ),
        "audit_grade_high": "🟢 Strong Protection!",
        "audit_grade_mid": "🟡 Moderate — Needs Hardening",
        "audit_grade_low": "🔴 High Risk — Fix Immediately!",
        "audit_all_good": "✅ Excellent! You have all key Telegram security protections in place. Stay alert for suspicious links and files!",
        "audit_rec_header": "<b>Recommended Fixes:</b>\n",
        "scan_usage": "ℹ️ Usage: <code>/scan https://example.com</code> or send/forward any link, file, or message here.",
        "scanning": "🔎 Scanning for threats...",
        "risk_safe": "🟢 SAFE",
        "risk_suspicious": "🟡 SUSPICIOUS",
        "risk_dangerous": "🔴 DANGEROUS",
        "url_report_title": "🔗 <b>URL Scan Report:</b>",
        "file_report_title": "📎 <b>File Scan Report:</b>",
        "scam_msg_title": "⚠️ <b>Message Threat Analysis:</b>",
        "no_threat_found": "✅ No obvious threat detected. Always stay cautious and never enter Telegram OTP codes or passwords on unknown websites!",
        "forwarded_scammer_alert": (
            "🚨 <b>Warning! The forwarded account is listed in our Scam Database:</b>\n"
            "• Account: <code>{value}</code>\n"
            "• Status: {status}\n"
            "• Reports: {count}\n"
            "• Reason: {reason}"
        ),
        "check_usage": "ℹ️ Usage: <code>/check @username</code> or <code>/check domain.com</code> or <code>/check 123456789</code>",
        "check_clean": "✅ No scam records found for <code>{target}</code> yet. Stay cautious anyway!",
        "check_found": (
            "🚨 <b>Scam Alert — Record Found!</b>\n\n"
            "• Target: <code>{value}</code> ({entity_type})\n"
            "• Status: {status}\n"
            "• Reports: <b>{count}</b>\n"
            "• Reason: {reason}"
        ),
        "status_verified": "🔴 Admin Verified Scam",
        "status_community": "🟡 Community Reported",
        "report_usage": "ℹ️ Usage: <code>/report @username Phishing link scam</code> or <code>/report fake-tg.xyz Fake login site</code>",
        "report_saved": (
            "✅ <b>Your report has been recorded!</b>\n"
            "• Target: <code>{value}</code>\n"
            "• Total Reports: <b>{count}</b>\n"
            "• Reason: {reason}\n\n"
            "🙏 Thank you for helping protect the Telegram community!"
        ),
        "admin_only": "⛔ This command is restricted to Admins only.",
        "group_only": "ℹ️ This command can only be used inside a Group or Supergroup.",
        "group_welcome": (
            "🛡️ <b>Mekong Protection Bot is now guarding this group!</b>\n\n"
            "Please promote me to <b>Admin (Delete messages & Ban users)</b> to enable automatic protection.\n"
            "Admins can run <code>/protect</code> anytime to configure shields."
        ),
        "group_panel_title": (
            "🛡️ <b>Group Security Panel: {title}</b>\n"
            "📊 Total Threats Blocked: <b>{blocked}</b>\n\n"
            "Tap buttons below to toggle protection shields:"
        ),
        "group_threat_deleted": (
            "🛡️ <b>Mekong Protection — Threat Removed!</b>\n\n"
            "👤 Sender: {user}\n"
            "⚠️ Threat: <b>{category}</b>\n"
            "🔎 Reason: {reason}\n"
            "⚡ Action: {action}"
        ),
        "action_delete_warn": "Deleted & Warned",
        "action_mute": "Deleted & Muted (1 hour)",
        "action_ban": "Deleted & Banned",
        "whitelist_usage": (
            "ℹ️ Usage:\n"
            "• <code>/whitelist add example.com</code>\n"
            "• <code>/whitelist remove example.com</code>\n"
            "• <code>/whitelist list</code>"
        ),
        "whitelist_added": "✅ Added <code>{domain}</code> to this group's whitelist.",
        "whitelist_removed": "🗑️ Removed <code>{domain}</code> from this group's whitelist.",
        "whitelist_list": "📋 <b>Whitelisted Domains in this Group:</b>\n{items}",
        "whitelist_empty": "📋 No whitelisted domains yet.",
        "verify_usage": "ℹ️ Usage: <code>/verify_scam &lt;@username | domain&gt;</code>",
        "verify_done": "✅ Marked <code>{value}</code> as a Verified Scam.",
        "verify_not_found": "❌ Record <code>{value}</code> not found in database.",
        "stats_text": (
            "📊 <b>Mekong Protection Bot Statistics</b>\n\n"
            "👤 Total Users: <b>{users}</b>\n"
            "👥 Protected Groups: <b>{groups}</b>\n"
            "🔎 Total Scans: <b>{total_scans}</b>\n"
            "🚨 High-Risk Threats Found: <b>{dangerous_scans}</b>\n"
            "🕵️ Scam Records: <b>{scam_records}</b> (Verified: {verified_scams})"
        ),
        "chat_auto_guide": (
            "🤖 <b>How to Enable Automatic Account Protection (Chat Automation)</b>\n"
            "Guard your personal inbox 24/7 automatically — whenever someone sends a hacking file (<code>.apk</code>/<code>.exe</code>) or phishing link, the bot <b>auto-deletes it and alerts you instantly</b>!\n\n"
            "<b>Setup Steps (Telegram Premium / Business):</b>\n"
            "1️⃣ Open Telegram <code>Settings → Telegram Business → Chatbots / Chat Automation</code>\n"
            "2️⃣ Enter this bot's username: <code>@{bot_username}</code>\n"
            "3️⃣ Choose <b>All private chats except...</b> (you can exclude trusted chats)\n"
            "4️⃣ <b>Important:</b> Enable <b>Delete Messages (Manage Messages)</b> permission so the bot can auto-delete malicious files!\n"
            "5️⃣ Once connected, use <code>/shield</code> anytime to manage your protection."
        ),
        "biz_connected": (
            "🛡️ <b>Chat Automation Auto-Shield Connected!</b>\n\n"
            "• Protection Status: <b>🟢 Active 24/7</b>\n"
            "• Auto-Delete Permission: {delete_perm}\n\n"
            "Use <code>/shield</code> anytime to customize your settings."
        ),
        "biz_perm_ok": "✅ Granted (Auto-Delete ON)",
        "biz_perm_missing": "⚠️ Delete Messages permission not granted (Bot will alert you, but cannot auto-delete yet — enable Delete Messages in Chat Automation)",
        "biz_disconnected": "⏸️ <b>Chat Automation Auto-Shield Disconnected.</b> You can reconnect anytime in Settings → Chat Automation.",
        "biz_panel_title": (
            "🤖 <b>Your Chat Automation Auto-Shield Control Panel</b>\n\n"
            "• Connection: {conn_status}\n"
            "• Delete Permission: {delete_perm}\n"
            "• Threats Blocked: <b>{blocked}</b>\n\n"
            "Tap buttons below to customize your shield:"
        ),
        "biz_status_on": "🟢 Connected (Active)",
        "biz_status_off": "🔴 Disabled",
        "biz_threat_alert": (
            "{header}\n\n"
            "👤 Sender: {sender}\n"
            "🚨 Threat: <b>{category}</b> ({score}/100)\n"
            "🎯 Target: <code>{target}</code>\n"
            "🔎 Details:\n{reasons}\n\n"
            "⚡ Action: {action}"
        ),
        "biz_alert_header_deleted": "🛡️ <b>Chat Automation Shield — Malicious File/Message Auto-Deleted!</b>",
        "biz_alert_header_warn": "⚠️ <b>Chat Automation Shield — Threat Warning in Your Inbox!</b>",
        "biz_action_deleted": "🗑️ Auto-deleted from your private chat",
        "biz_action_warn_only": "👀 Not deleted (suspicious — inspect carefully before opening!)",
        "biz_action_no_perm": "⚠️ Could not auto-delete (missing Delete Messages permission in Chat Automation) — delete manually and DO NOT open!",
        "biz_chat_warning": "⚠️ [Mekong Protection] This message/file was flagged as a security threat ({category}) and removed to protect this account.",
    },
}


def t(lang: str, key: str, **kwargs: Any) -> str:
    """Translate a key into the target language ('km' or 'en')."""
    selected = lang if lang in STRINGS else "km"
    template = STRINGS[selected].get(key) or STRINGS["en"].get(key, key)
    if kwargs:
        return template.format(**kwargs)
    return template
