/**
 * News Fetcher Script - OSINT Security Monitor
 * מערכת "מבט מיצד" - גזרת מזרח גוש עציון
 * Retention: 72 hours only
 */

const admin = require('firebase-admin');
const { Translate } = require('@google-cloud/translate').v2;
const { parseString } = require('xml2js');
const { promisify } = require('util');

const parseXml = promisify(parseString);
const GOOGLE_TRANSLATE_KEY = process.env.GOOGLE_TRANSLATE_KEY;

// ==========================================
// OSINT CONFIGURATION v3 - Master OSINT
// גרסה 3: סינון שפה וחובת צירופים
// ==========================================

// מרכז הגזרה - מיצד (נקודת ייחוס לחישוב מרחקים)
const MEITZAD_CENTER = { lat: 31.5347, lon: 35.1314 };
const MAX_DISTANCE_KM = 15; // מרחק מקסימלי בק"מ

// ==========================================
// 1. מסנן שפה ומקורות (Anti-Persian & Global Noise)
// ==========================================

// מילים פרסיות לזיהוי (התעלם מתוכן שמכיל אותן)
const PERSIAN_KEYWORDS = ['تهران', 'ایران', 'سپاه', 'طهران', 'ايران'];

// אותיות פרסיות ייחודיות (ג, צ', פ, ז')
const PERSIAN_LETTERS = /[گچپژ]/;

// דומיינים לסינון
const BLOCKED_DOMAINS = ['.ir', 'farsnews', 'tasnimnews', 'mehrnews', 'irna.ir', 'presstv'];

// פונקציית סינון שפה - רק ערבית ועברית
function isValidLanguage(text) {
    if (!text) return false;

    // בדיקת מילים פרסיות
    for (const word of PERSIAN_KEYWORDS) {
        if (text.includes(word)) {
            console.log('🚫 Persian content detected, skipping');
            return false;
        }
    }

    // בדיקת אותיות פרסיות
    if (PERSIAN_LETTERS.test(text)) {
        console.log('🚫 Persian letters detected, skipping');
        return false;
    }

    return true;
}

// בדיקת דומיין
function isBlockedDomain(url) {
    if (!url) return false;
    const lowerUrl = url.toLowerCase();
    return BLOCKED_DOMAINS.some(domain => lowerUrl.includes(domain));
}

// ==========================================
// 2. מטריצת השילובים (The Combination Rule)
// קבוצה א': מיקומים (Locations)
// ==========================================

// P1 - עדיפות עליונה: התראה על כל אזכור (ללא צורך באירוע)
const PRIORITY_1_LOCATIONS = [
    { ar: 'أصفر', he: 'מיצד', altHe: 'אספר', en: 'Asfar/Meitzad', lat: 31.5347, lon: 35.1314 },
    { ar: 'ميتساد', he: 'מיצד', en: 'Meitzad', lat: 31.5347, lon: 35.1314 },
    { ar: 'اصفر', he: 'אספר', en: 'Asfar', lat: 31.5347, lon: 35.1314 },
    { ar: 'جورة الخيل', he: "גורת אלחיל", altHe: "ג'ורת אל-חיל", en: 'Goret al-Khil', lat: 31.5380, lon: 35.1280 },
    { ar: 'أم البطم', he: 'אום אלבוטום', altHe: 'אום אל-בוטום', en: 'Umm al-Butum', lat: 31.5250, lon: 35.1200 },
    { ar: 'القنوب', he: 'אל קנוב', altHe: 'אל-קנוב', en: 'Al-Qanoub', lat: 31.5150, lon: 35.1100 },
];

// P2 - עדיפות גזרתית: חובת צירוף מקבוצה ב' (אירועים)
const PRIORITY_2_LOCATIONS = [
    { ar: 'وادي سعير', he: 'ואדי סעיר', en: 'Wadi Sair', lat: 31.5450, lon: 35.1050 },
    { ar: 'مفرق سعير', he: 'צומת סעיר', altHe: 'צומת ה-T', en: 'Sair Junction', lat: 31.5480, lon: 35.1050 },
    { ar: 'سعير', he: 'סעיר', en: 'Sair', lat: 31.5528, lon: 35.0983 },
    { ar: 'الشيوخ', he: 'שיוח', altHe: "שיוח'", en: 'Al-Shuyukh', lat: 31.5347, lon: 35.0683 },
    { ar: 'بيت فجار', he: "בית פג'אר", en: 'Beit Fajjar', lat: 31.6172, lon: 35.1128 },
    { ar: 'المنية', he: 'אל מנייה', altHe: 'אל-מנייה', en: 'Al-Minya', lat: 31.5033, lon: 35.1378 },
    { ar: 'كيسان', he: 'כייסאן', en: 'Kisan', lat: 31.5100, lon: 35.1450 },
    { ar: 'تقوع', he: 'תקוע', en: 'Tekoa', lat: 31.6350, lon: 35.2100 },
];

// P3 - צירים ונקודות: חובת צירוף מקבוצה ב' (אירועים)
const PRIORITY_3_LOCATIONS = [
    { ar: 'خط 60', he: 'ציר 60', en: 'Route 60', lat: 31.5400, lon: 35.1000 },
    { ar: 'الالتفافي', he: 'המעקף', altHe: 'עוקף', en: 'Bypass Road', lat: 31.5400, lon: 35.1000 },
    { ar: 'طريق أصفر', he: 'כביש מיצד', en: 'Meitzad Road', lat: 31.5350, lon: 35.1300 },
    { ar: 'البرج', he: 'הפילבוקס', altHe: 'פילבוקס', en: 'Pillbox', lat: 31.5360, lon: 35.1250 },
    { ar: 'البوابة', he: 'השער', en: 'The Gate', lat: 31.5340, lon: 35.1300 },
];

// ==========================================
// פונקציית חישוב מרחק גיאוגרפי (Haversine)
// ==========================================
function haversineDistance(lat1, lon1, lat2, lon2) {
    const R = 6371; // רדיוס כדור הארץ בק"מ
    const dLat = (lat2 - lat1) * Math.PI / 180;
    const dLon = (lon2 - lon1) * Math.PI / 180;
    const a =
        Math.sin(dLat / 2) * Math.sin(dLat / 2) +
        Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) *
        Math.sin(dLon / 2) * Math.sin(dLon / 2);
    const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
    return R * c; // מרחק בק"מ
}

function isWithinRange(location) {
    if (!location.lat || !location.lon) return true; // אם אין קואורדינטות, מאשרים
    const distance = haversineDistance(
        MEITZAD_CENTER.lat, MEITZAD_CENTER.lon,
        location.lat, location.lon
    );
    return distance <= MAX_DISTANCE_KM;
}

// ==========================================
// קבוצה ב': אירועים ופעולות (Events)
// ==========================================

const EVENT_KEYWORDS = {
    // ירי וטרור (urgencyBoost: 4-5)
    shooting: {
        keywords: ['إطلاق نار', 'إطلاق النار', 'اطلاق نار', 'رصاص', 'قنص', 'نيران'],
        he: 'ירי',
        urgencyBoost: 5
    },
    ied: {
        keywords: ['عبوة', 'عبوة ناسفة', 'كوع'], // כולל מטען צינור
        he: 'מטען',
        urgencyBoost: 5
    },
    molotov: {
        keywords: ['زجاجات حارقة', 'زجاجة حارقة', 'مولتوف', 'حارقة'],
        he: 'בקת"ב',
        urgencyBoost: 4
    },
    stones: {
        keywords: ['رشق حجارة', 'حجارة', 'رشق', 'القاء حجارة'],
        he: 'אבנים',
        urgencyBoost: 3
    },
    terror: {
        keywords: ['عملية', 'طعن', 'دهس', 'استشهادي'],
        he: 'פיגוע',
        urgencyBoost: 5
    },
    infiltration: {
        keywords: ['اقتحام مستوطنة', 'تسلل', 'اختراق'],
        he: 'חדירה ליישוב',
        urgencyBoost: 5
    },

    // צבא וחיכוך (urgencyBoost: 2-3)
    raid: {
        keywords: ['اقتحام', 'مداهمة'],
        he: 'פשיטה',
        urgencyBoost: 3
    },
    search: {
        keywords: ['تمشيط', 'تفتيش'],
        he: 'סריקות',
        urgencyBoost: 2
    },
    arrest: {
        keywords: ['اعتقال', 'حملة اعتقالات', 'معتقل'],
        he: 'מעצר',
        urgencyBoost: 3
    },
    clashes: {
        keywords: ['مواجهات', 'اشتباك', 'اشتباكات', 'مناوشات'],
        he: 'עימותים',
        urgencyBoost: 3
    },
    specialForces: {
        keywords: ['قوة خاصة', 'مستعربين', 'وحدة خاصة'],
        he: 'כוח מיוחד',
        urgencyBoost: 3
    },

    // חסימות (urgencyBoost: 2-3)
    closure: {
        keywords: ['إغلاق', 'اغلاق'],
        he: 'סגירה',
        urgencyBoost: 2
    },
    checkpoint: {
        keywords: ['حاجز', 'حواجز', 'نقطة تفتيش'],
        he: 'מחסום',
        urgencyBoost: 2
    },
    earthBlock: {
        keywords: ['سدة ترابية', 'سدة', 'حاجز ترابي'],
        he: 'חסימת עפר',
        urgencyBoost: 2
    },
    traffic: {
        keywords: ['أزمة', 'ازمة سير', 'أزمة مرورية'],
        he: 'עומס תנועה בטחוני',
        urgencyBoost: 2
    },

    // פעילות חשודה (urgencyBoost: 2)
    suspicious: {
        keywords: ['مشبوه', 'سيارة مشبوهة', 'تحركات مشبوهة', 'مراقبة'],
        he: 'פעילות חשודה',
        urgencyBoost: 2
    },

    // מתנחלים (urgencyBoost: 3-4)
    settlers: {
        keywords: ['مستوطنين', 'مستوطنون', 'قطعان', 'قطعان المستوطنين', 'مستوطنة'],
        he: 'מתנחלים',
        urgencyBoost: 3
    },
    settlerAttack: {
        keywords: ['اعتداء مستوطنين', 'هجوم مستوطنين', 'مستوطنون يهاجمون', 'اعتداءات المستوطنين'],
        he: 'תקיפת מתנחלים',
        urgencyBoost: 4
    },

    // אלימות והתקפות (urgencyBoost: 3-4)
    violence: {
        keywords: ['عنف', 'اعتداء', 'ضرب', 'اعتداءات'],
        he: 'אלימות',
        urgencyBoost: 3
    },
    attack: {
        keywords: ['هجوم', 'هجمات', 'مهاجمة', 'اعتداء على'],
        he: 'התקפה',
        urgencyBoost: 4
    },

    // שריפות והצתות (urgencyBoost: 3-4)
    fire: {
        keywords: ['حريق', 'حرائق', 'إحراق', 'احراق', 'اشعال', 'حرق'],
        he: 'שריפה/הצתה',
        urgencyBoost: 4
    },

    // נזק לרכוש (urgencyBoost: 2-3)
    vandalism: {
        keywords: ['تخريب', 'تكسير', 'اتلاف', 'شعارات عنصرية', 'كتابات'],
        he: 'ונדליזם',
        urgencyBoost: 3
    },

    // גניבות וחקלאות (urgencyBoost: 2)
    theft: {
        keywords: ['سرقة', 'سرقات', 'قطع اشجار', 'اقتلاع', 'محاصيל'],
        he: 'גניבה/נזק חקלאי',
        urgencyBoost: 2
    },

    // === חיכוך וקרקעות - דגש מיוחד לגזרה ===
    landPlanting: {
        keywords: ['زراعة أشجار', 'زراعة', 'غرس', 'شتلات'],
        he: 'שתילת עצים',
        urgencyBoost: 4
    },
    plowing: {
        keywords: ['حراثة', 'فلاحة', 'جرار', 'حرث'],
        he: 'חריש',
        urgencyBoost: 4
    },
    landInvasion: {
        keywords: ['اقتحام أرض', 'استيلاء', 'سيطرة على أرض', 'مصادرة أراضي'],
        he: 'פלישה לקרקע',
        urgencyBoost: 4
    },
    illegalBuilding: {
        keywords: ['بناء غير قانوني', 'بناء عشوائي', 'كرفان', 'خيمة', 'إنشاء'],
        he: 'מבנה לא חוקי',
        urgencyBoost: 4
    },
    fencing: {
        keywords: ['سياج', 'سور', 'تسييج', 'أسلاك شائكة'],
        he: 'גידור',
        urgencyBoost: 4
    },

    // הפגנות וצעידות (urgencyBoost: 3)
    march: {
        keywords: ['مسيرة', 'مظاهرة', 'احتجاج', 'تظاهرة'],
        he: 'צעדה/הפגנה',
        urgencyBoost: 3
    },
    jeeps: {
        keywords: ['جيبات', 'آليات عسكرية', 'همر'],
        he: "ג'יפים צבאיים",
        urgencyBoost: 3
    }
};

// ==========================================
// 🚫 מילות סינון (Anti-Noise) - רעש מקומי
// מסנן: מכירות, חתונות, ספורט, דרושים
// ==========================================
const IGNORE_KEYWORDS = [
    // מסחר ומכירות
    'بيع', 'شراء', 'للبيع', 'مطلوب', 'ايجار', 'تأجير', 'سعر', 'أسعار',
    // אירועים חברתיים
    'وفاة طبيعية', 'أفراح', 'زفاف', 'عرس', 'تهنئة', 'مبروك', 'الف مبروك', 'عقد قران',
    // עבודה
    'وظيفة', 'عمل', 'توظيف', 'فرصة عمل',
    // ספורט ובידור
    'مباراة', 'بث مباشر', 'كرة القدم', 'الدوري', 'المنتخب',
    // מזג אוויר ושגרה
    'حالة الطقس', 'درجات الحرارة'
];

// ==========================================
// 🌍 מילות רעש גלובלי (Anti-Global News)
// מסנן: חדשות בינלאומיות, פוליטיקה עולמית
// ==========================================
const GLOBAL_NOISE_KEYWORDS = [
    // אוקראינה/רוסיה
    'أوكرانيا', 'اوكرانيا', 'روسيا', 'بوتين', 'زيلينسكي', 'الكرملين', 'موسكو',
    // ארה"ב
    'واشنطن', 'أمريكا', 'امريكا', 'بايدن', 'ترامب', 'البيت الأبيض', 'الكونغرس',
    'كوشنر', 'ويتكوف',
    // פוליטיקה בינלאומית
    'الأمم المتحدة', 'مجلس الأمن', 'الاتحاد الأوروبي',
    // מדינות אחרות
    'إيران النووي', 'كوريا الشمالية', 'الصين', 'بكين',
    // עברית - רעש גלובלי
    'אוקראינה', 'רוסיה', 'פוטין', 'זלנסקי', 'ביידן', 'טראמפ', 'הבית הלבן'
];

// ==========================================
// 🛑 ביטויים לסינון (Phrase-Level Exceptions)
// ביטויים שלמים שיש להתעלם מהם גם אם מכילים מילות מפתח
// ==========================================
const IGNORE_PHRASES = [
    'وقف إطلاق النار',    // הפסקת אש - לא רלוונטי (פוליטיקה)
    'وقف إطلاق نار',      // הפסקת אש - וריאציה
    'اتفاق وقف النار',    // הסכם הפסקת אש
    'هدنة',               // הפוגה
    'مفاوضات السلام',     // משא ומתן לשלום
    'المفاوضات',          // המשא ומתן
    'الرئيس الأمريكي',    // הנשיא האמריקאי
    'وزير الخارجية',      // שר החוץ
    'הפסקת אש',           // עברית
    'משא ומתן'            // עברית
];

// ==========================================
// 📍 מילים גיאוגרפיות לסינון (לא רלוונטי לגזרה)
// ==========================================
const LOCATION_FILTER_KEYWORDS = [
    // עזה
    'غزة', 'قطاع غزة', 'עזה', 'רצועת עזה', 'Gaza',
    // צפון הגדה
    'جنين', 'ג\'נין', 'نابلس', 'שכם', 'طولكرم', 'טול כרם',
    // מרכז הגדה
    'رام الله', 'רמאללה', 'ramallah',
    // בקעת הירדן
    'اريحا', 'יריחו', 'الأغوار',
    // לבנון/סוריה - כל הווריאציות
    'لبنان', 'לבנון', 'اللبناني', 'اللبنانية',
    'سوريا', 'סוריה', 'السوري', 'السورية', 'الساحل السوري', 'دمشق',
    'حزب الله', 'חיזבאללה',
    // ירדן
    'الأردن', 'ירדן', 'عمان',
    // מצרים
    'مصر', 'מצרים', 'القاهرة',
    // עיראק
    'العراق', 'עיראק', 'بغداد',
    // תימן
    'اليمن', 'תימן', 'الحوثي', 'الحوثيين'
];

// ==========================================
// קבוצה ב' (חדש): מילות אנשים/שחקנים (People/Actors)
// תנאי הכרחי לסינון משולש
// ==========================================
const PEOPLE_KEYWORDS = [
    // מתנחלים
    'مستوطنين', 'مستوطنون', 'مستوطن', 'قطعان', 'مתנחל', 'מתנחלים', 'מתנחלות',
    // אזרחים
    'مواطن', 'مواطنين', 'مدني', 'مدنيين', 'אזרח', 'אזרחים', 'אזרחית',
    // חיילים/כוחות
    'جندي', 'جنود', 'عسكري', 'قوات', 'חייל', 'חיילים', 'לוחם', 'לוחמים', 'שוטר', 'שוטרים',
    // פלסטינים
    'فلسطيني', 'فلسطينيين', 'شاب', 'شبان', 'פלסטיני', 'פלסטינים',
    // ילדים/נשים
    'طفل', 'أطفال', 'امرأة', 'نساء', 'ילד', 'ילדים', 'אישה', 'נשים',
    // קורבנות/פצועים
    'شهيد', 'شهداء', 'جريح', 'جرحى', 'مصاب', 'مصابين', 'הרוג', 'הרוגים', 'פצוע', 'פצועים', 'נפגע', 'נפגעים',
    // קבוצות
    'مجموعة', 'عصابة', 'קבוצה', 'כנופיה', 'חוליה',
    // נהג/נוסע
    'سائق', 'راكب', 'נהג', 'נוסע', 'נוסעים'
];

// ==========================================
// קבוצה ג': מילות אלימות/אירוע (Violence/Event)
// תנאי הכרחי לסינון משולש
// ==========================================
const VIOLENCE_KEYWORDS = [
    // ירי
    'إطلاق نار', 'اطلاق نار', 'رصاص', 'قنص', 'أطلق النار', 'ירי', 'יורה', 'ירו',
    // דקירה
    'طعن', 'طعنة', 'سكين', 'דקירה', 'דקר', 'סכין',
    // דריסה
    'دهس', 'دهست', 'دهسته', 'דריסה', 'דרס', 'פגע ברכב',
    // פיצוץ/מטען
    'عبوة', 'انفجار', 'تفجير', 'פיצוץ', 'מטען', 'התפוצץ',
    // בקבוקי תבערה
    'مولتوف', 'زجاجة حارقة', 'زجاجات حارقة', 'בקבוק תבערה', 'בקת"ב',
    // אבנים
    'رشق حجارة', 'حجارة', 'رشق', 'יידוי אבנים', 'אבנים', 'זריקת אבנים',
    // תקיפה/אלימות
    'اعتداء', 'هجوم', 'ضرب', 'عنف', 'תקיפה', 'תקף', 'היכה', 'אלימות', 'הותקף',
    // פציעה/הריגה
    'إصابة', 'قتل', 'استشهد', 'جرح', 'פציעה', 'נפצע', 'נהרג', 'הרג',
    // פיגוע
    'عملية', 'פיגוע', 'אירוע טרור',
    // חדירה
    'تسلل', 'اقتحام', 'חדירה', 'חדר', 'פרץ',
    // שריפה
    'حريق', 'إحراق', 'حرق', 'שריפה', 'הצית', 'הצתה',
    // חטיפה
    'اختطاف', 'خطف', 'חטיפה', 'חטף', 'נחטף'
];

// ==========================================
// ערוצי טלגרם
// ==========================================
const TELEGRAM_CHANNELS = [
    'ssjkbbm',
    'alaroub1',
    'H99EOHYlwCI4ZTAy',
    'marahrabahnow',
    'alaroud4',
    'saeare',
    'sifjf565655hb',
    'beitommer'
];

// ==========================================
// 📡 מקורות היפר-מקומיים (Source-Aware Filtering)
// ==========================================
//
// *** THE "LOCAL PASS" RULE ***
//
// ערוצי טלגרם אלו הם מקומיים לגזרת סעיר-שיוח'-מיצד.
// כל הודעה מהערוצים האלה עם מילת אירוע ברמה 3+ מאושרת
// אוטומטית - ללא צורך בהצלבת מיקום (P1/P2/P3).
//
// הלוגיקה:
// 1. הודעה מערוץ מקומי → בדיקת רעש בלבד → אם יש EVENT ברמה 3+ → אושר!
// 2. הודעה ממקור אחר → חובה: מיקום + אנשים + אלימות (Triple Rule)
//
// להוספת/הסרת ערוצים: ערוך את הרשימה למטה
// ==========================================
const HYPER_LOCAL_SOURCES = [
    'ssjkbbm',          // ערוץ מקומי - גזרת גוש עציון
    'alaroub1',         // ערוץ אל-ערוב - מחנה פליטים
    'H99EOHYlwCI4ZTAy', // ערוץ מקומי - אזור סעיר
    'marahrabahnow',    // ערוץ מרח רבאח - כפר סמוך
    'alaroud4',         // ערוץ אל-ערוד - אזור חברון
    'saeare',           // ערוץ סעיר - העיר סעיר
    'sifjf565655hb',    // ערוץ מקומי נוסף - גזרה
    'beitommer'         // ערוץ בית עומר
];

/**
 * בודק אם מקור הוא היפר-מקומי (Local Pass Rule)
 * @param {string} source - שם המקור (למשל "Telegram: saeare")
 * @returns {boolean} - true אם המקור מקומי ומקבל "מעבר מקומי"
 */
function isHyperLocalSource(source) {
    if (!source) return false;
    const sourceLower = source.toLowerCase();
    return HYPER_LOCAL_SOURCES.some(local => sourceLower.includes(local.toLowerCase()));
}

/**
 * בודק אם טקסט מכיל ביטוי לסינון (כמו "הפסקת אש")
 * @param {string} text - הטקסט לבדיקה
 * @returns {boolean} - true אם נמצא ביטוי לסינון
 */
function containsIgnorePhrase(text) {
    if (!text) return false;
    return IGNORE_PHRASES.some(phrase => text.includes(phrase));
}

/**
 * בודק אם טקסט מכיל רעש גלובלי (אוקראינה, ארה"ב וכו')
 * @param {string} text - הטקסט לבדיקה
 * @returns {boolean} - true אם נמצא רעש גלובלי
 */
function containsGlobalNoise(text) {
    if (!text) return false;
    return GLOBAL_NOISE_KEYWORDS.some(keyword => text.includes(keyword));
}

// ==========================================
// שאילתות Google News - מיקום + אירוע בטחוני בלבד
// ממוקד: מתנחלים, פיגועים, פשיטות, מעצרים, ירי
// ==========================================
const GOOGLE_NEWS_QUERIES = [
    // גוש עציון - אירועים בטחוניים בלבד
    'غوش عتصيون إطلاق نار',      // גוש עציון ירי
    'غوش عتصيون عملية',           // גוש עציון פיגוע
    'غوش عتصيون مستوطنين اعتداء', // גוש עציון תקיפת מתנחלים
    'غوش عتصيون طعن',             // גוש עציון דקירה
    'غوش عتصيون دهس',             // גוש עציון דריסה

    // סעיר - אירועים בטחוניים
    'سعير إطلاق نار',             // סעיר ירי
    'سعير اقتحام اعتقال',         // סעיר פשיטה מעצר
    'سعير مستوطنين اعتداء',       // סעיר תקיפת מתנחלים
    'سعير مواجهات جيش',           // סעיר עימותים צבא

    // שיוח' - אירועים בטחוניים
    'الشيوخ اقتحام جيش',          // שיוח' פשיטת צבא
    'الشيوخ مستوطنين اعتداء',     // שיוח' תקיפת מתנחלים
    'الشيوخ إطلاق نار',           // שיוח' ירי

    // ציר 60 - אירועים בטחוניים
    'خط 60 إطلاق نار',            // ציר 60 ירי
    'خط 60 عملية',                // ציר 60 פיגוע
    'خط 60 مستوطنين حجارة',       // ציר 60 מתנחלים אבנים
    'خط 60 مولتوف',               // ציר 60 מולוטוב

    // עברית - אירועים בטחוניים בלבד
    'גוש עציון פיגוע',
    'גוש עציון ירי',
    'גוש עציון תקיפת מתנחלים',
    'סעיר פשיטה מעצרים',
    'סעיר ירי',
    'ציר 60 פיגוע',
    'ציר 60 ירי אבנים',
];

// ==========================================
// שאילתות X/Twitter - מיקום + אירוע בטחוני בלבד
// ==========================================
const TWITTER_QUERIES = [
    // גוש עציון - אירועים בטחוניים
    'site:x.com غوش عتصيون إطلاق نار',
    'site:x.com غوش عتصيون عملية',
    'site:x.com غوش عتصيון مستوطنين',
    'site:x.com גוש עציון פיגוע',
    'site:x.com גוש עציון ירי',

    // סעיר - אירועים בטחוניים
    'site:x.com سعير إطلاق نار',
    'site:x.com أصفر مستوטنة',
    'site:x.com جورة الخيل',
    'site:x.com أم البطم عبوة',
    'site:x.com القنوب رشق حجارة',
    'site:x.com سعير إطلاق نار',
    'site:x.com سعير مواجهات',
    'site:x.com سعير اقتحام',
    'site:x.com الشيوخ جيش',
    'site:x.com الشيوخ مواجهات',
    'site:x.com بيت فجار حجارة',
    'site:x.com خط 60 مولتوف',
    'site:x.com غوش عتصيون عملية',

    // Hebrew - Location + Event combinations
    'site:x.com מיצד ירי',
    'site:x.com מיצד פיגוע',
    'site:x.com סעיר עימותים',
    'site:x.com סעיר צבא',
    'site:x.com גוש עציון פיגוע',
    'site:x.com גוש עציון ירי',
    'site:x.com ציר 60 אבנים',
    'site:x.com ציר 60 בקבוקי תבערה',
];

// ==========================================
// Nitter Instances (גיבוי - לא תמיד זמינים)
// ==========================================
const NITTER_INSTANCES = [
    'nitter.privacydev.net',
    'nitter.poast.org',
    'nitter.1d4.us'
];

// מונה כשלונות לכל Instance
const nitterFailures = {};
NITTER_INSTANCES.forEach(i => nitterFailures[i] = 0);
const MAX_NITTER_FAILURES = 3; // אחרי 3 כשלונות, מדלג על ה-instance

// ==========================================
// 3. ANALYSIS FUNCTIONS - רמות דחיפות וצבעים
// ==========================================

/**
 * פונקציה מיוחדת לניתוח מקורות היפר-מקומיים (LOCAL PASS RULE)
 * לא דורשת הצלבת מיקום - רק מילת אירוע ברמה 3+
 *
 * @param {string} text - תוכן ההודעה
 * @param {string} sourceName - שם המקור
 * @returns {object|null} - תוצאת הניתוח או null אם לא רלוונטי
 */
function analyzeHyperLocalContent(text, sourceName) {
    console.log(`🔍 Analyzing hyper-local content from: ${sourceName}`);

    // === בדיקת ביטויים לסינון (Ceasefire Rule) ===
    if (containsIgnorePhrase(text)) {
        console.log(`🛑 Hyper-local: Contains ignore phrase (ceasefire/negotiations)`);
        return null;
    }

    let eventCategory = null;
    let eventBoost = 0;
    let foundKeyword = null;

    // חיפוש מילת אירוע ברמת דחיפות 3 ומעלה
    for (const [category, data] of Object.entries(EVENT_KEYWORDS)) {
        if (data.urgencyBoost >= 3) {
            for (const keyword of data.keywords) {
                if (text.includes(keyword)) {
                    // === THE CEASEFIRE RULE ===
                    // אם מצאנו "إطلاق نار" (ירי), בדוק שזה לא "وقف إطلاق نار" (הפסקת אש)
                    if (keyword === 'إطلاق نار' || keyword === 'اطلاق نار') {
                        if (text.includes('وقف إطلاق') || text.includes('وقف اطلاق')) {
                            console.log(`🛑 Ceasefire Rule: "${keyword}" is part of ceasefire phrase, skipping`);
                            continue;
                        }
                    }

                    eventCategory = data.he;
                    eventBoost = data.urgencyBoost;
                    foundKeyword = keyword;
                    console.log(`✅ Hyper-local: Found event "${keyword}" (${data.he}) - urgency ${eventBoost}`);
                    break;
                }
            }
        }
        if (eventCategory) break;
    }

    // בדיקת מילות אירוע דינמיות מ-Firebase
    if (!eventCategory) {
        const dynamicEvent = checkDynamicEventKeyword(text);
        if (dynamicEvent && dynamicEvent.urgency >= 3) {
            eventCategory = dynamicEvent.category || 'אירוע';
            eventBoost = dynamicEvent.urgency;
            foundKeyword = dynamicEvent.keyword;
            console.log(`✅ Hyper-local: Found DYNAMIC event "${dynamicEvent.keyword}" (${eventCategory}) - urgency ${eventBoost}`);
        }
    }

    // אם לא נמצאה מילת אירוע ברמה 3+ - לא רלוונטי
    if (!eventCategory || eventBoost < 3) {
        console.log(`❌ Hyper-local: No high-urgency event found`);
        return null;
    }

    // קביעת מיקום לפי שם המקור
    let locationHe = 'גזרת סעיר-שיוח׳';
    let location = 'Sair-Shuyukh Area';

    if (sourceName.includes('saeare') || sourceName.includes('سعير')) {
        locationHe = 'סעיר';
        location = 'Sair';
    } else if (sourceName.includes('alaroub')) {
        locationHe = 'אל-ערוב';
        location = 'Al-Aroub';
    } else if (sourceName.includes('marahrabah')) {
        locationHe = 'מרח רבאח';
        location = 'Marah Rabah';
    }

    // קביעת צבע ודחיפות
    let urgencyScore = Math.min(5, eventBoost);
    let colorCode = 'yellow';
    let status = 'relevant';

    if (urgencyScore >= 5) {
        colorCode = 'red';
        status = 'critical';
    } else if (urgencyScore >= 4) {
        colorCode = 'orange';
        status = 'high_priority';
    } else if (urgencyScore >= 3) {
        colorCode = 'yellow';
        status = 'relevant';
    }

    console.log(`🎯 Hyper-local APPROVED: [${colorCode.toUpperCase()}] ${eventCategory} @ ${locationHe}`);

    return {
        status: status,
        priority: 2, // P2 כברירת מחדל למקורות מקומיים
        urgency: urgencyScore,
        colorCode: colorCode,
        location: location,
        locationHe: locationHe,
        eventCategory: eventCategory,
        recommendedAction: getRecommendedAction(urgencyScore),
        distanceKm: 0,
        isHyperLocal: true,
        hyperLocalSource: sourceName
    };
}

/**
 * פונקציית ניתוח ראשית - מנתחת תוכן ומחזירה תוצאת OSINT
 *
 * @param {string} text - תוכן ההודעה
 * @param {string} sourceUrl - URL המקור
 * @param {string} sourceName - שם המקור
 * @returns {object|null} - תוצאת הניתוח או null אם לא רלוונטי
 */
function analyzeContent(text, sourceUrl = '', sourceName = '') {
    if (!text) return null;

    // ===== שלב -1: בדיקת מילות עקיפה (BYPASS RULE - הכי גבוה!) =====
    // מילות עקיפה מ-Admin Panel עוקפות את כל התנאים האחרים
    const bypassMatch = checkBypassKeyword(text);
    if (bypassMatch) {
        console.log(`⚡ BYPASS APPROVED: "${bypassMatch.keyword}" - skipping all other filters!`);

        // קביעת צבע לפי רמת דחיפות
        let colorCode = 'orange';
        let status = 'high_priority';
        if (bypassMatch.urgency >= 5) {
            colorCode = 'red';
            status = 'critical';
        } else if (bypassMatch.urgency <= 3) {
            colorCode = 'yellow';
            status = 'relevant';
        }

        return {
            status: status,
            priority: 1, // עדיפות גבוהה
            urgency: bypassMatch.urgency,
            colorCode: colorCode,
            location: 'מילת עקיפה',
            locationHe: 'מילת עקיפה',
            eventCategory: `עקיפה: ${bypassMatch.keyword}`,
            recommendedAction: getRecommendedAction(bypassMatch.urgency),
            distanceKm: 0,
            isBypass: true,
            bypassKeyword: bypassMatch.keyword
        };
    }

    // ===== שלב 0: בדיקת מקור היפר-מקומי (LOCAL PASS RULE) =====
    // בודק גם ברשימה הקבועה וגם בדינמית מ-Firebase
    const isHyperLocal = isHyperLocalSource(sourceName) || isDynamicTelegramChannel(sourceName);
    if (isHyperLocal) {
        console.log(`📍 Hyper-local source detected: ${sourceName}`);
    }

    // ===== שלב 1: סינון שפה (Anti-Persian) =====
    if (!isValidLanguage(text)) {
        return { status: 'ignore', reason: 'non-Arabic/Hebrew content' };
    }

    // ===== שלב 2: סינון דומיין =====
    if (isBlockedDomain(sourceUrl)) {
        console.log('🚫 Blocked domain, skipping');
        return { status: 'ignore', reason: 'blocked domain' };
    }

    // ===== שלב 3: Anti-Noise filter - רעש מקומי (קבוע + דינמי) =====
    for (const ignoreWord of IGNORE_KEYWORDS) {
        if (text.includes(ignoreWord)) {
            return { status: 'ignore', reason: 'noise content' };
        }
    }
    // בדיקת רעש דינמי מ-Firebase
    if (containsDynamicNoiseKeyword(text)) {
        console.log('🚫 Filtered out (dynamic noise keyword)');
        return { status: 'ignore', reason: 'dynamic noise content' };
    }

    // ===== שלב 3.1: Anti-Global News filter - רעש בינלאומי (קבוע + דינמי) =====
    if (containsGlobalNoise(text)) {
        console.log('🌍 Filtered out (global news - Ukraine/USA/etc)');
        return { status: 'ignore', reason: 'global news noise' };
    }
    if (containsDynamicGlobalNoise(text)) {
        console.log('🌍 Filtered out (dynamic global noise)');
        return { status: 'ignore', reason: 'dynamic global noise' };
    }

    // ===== שלב 3.2: Phrase-Level Exceptions (Ceasefire Rule) =====
    if (containsIgnorePhrase(text)) {
        console.log('🛑 Filtered out (ignore phrase - ceasefire/negotiations)');
        return { status: 'ignore', reason: 'ignore phrase detected' };
    }

    // ===== שלב 3.5: סינון מיקומים לא רלוונטיים (קבוע + דינמי) =====
    for (const locationWord of LOCATION_FILTER_KEYWORDS) {
        if (text.includes(locationWord)) {
            console.log(`🚫 Filtered out (irrelevant location: ${locationWord})`);
            return { status: 'ignore', reason: 'irrelevant location' };
        }
    }
    if (containsDynamicLocationFilter(text)) {
        console.log('📍 Filtered out (dynamic location filter)');
        return { status: 'ignore', reason: 'dynamic location filter' };
    }

    // ===== שלב 3.7: בדיקת שאילתות מותאמות מהניהול (CUSTOM QUERY BOOST) =====
    // שאילתות שהמנהל הוסיף - אחרי סינון רעש ומיקומים לא רלוונטיים
    // עוקף את חוק המשולש (מיקום+אנשים+אלימות) אבל לא את סינון המיקומים
    const customQueryMatch = checkCustomQueryMatch(text);
    if (customQueryMatch) {
        console.log(`🎯 CUSTOM QUERY APPROVED: "${customQueryMatch.text}" (priority: ${customQueryMatch.priority})`);

        // קביעת צבע לפי סדר עדיפות
        let colorCode = 'yellow';
        let status = 'relevant';
        if (customQueryMatch.priority >= 5) {
            colorCode = 'red';
            status = 'critical';
        } else if (customQueryMatch.priority >= 4) {
            colorCode = 'orange';
            status = 'high_priority';
        } else if (customQueryMatch.priority >= 3) {
            colorCode = 'yellow';
            status = 'relevant';
        } else {
            colorCode = 'blue';
            status = 'relevant';
        }

        return {
            status: status,
            priority: 1, // שאילתה מותאמת = עדיפות גבוהה
            urgency: customQueryMatch.priority,
            colorCode: colorCode,
            location: 'שאילתה מותאמת',
            locationHe: 'שאילתה מותאמת',
            eventCategory: customQueryMatch.category || 'שאילתה מותאמת',
            recommendedAction: getRecommendedAction(customQueryMatch.priority),
            distanceKm: 0,
            isCustomQuery: true,
            customQueryText: customQueryMatch.text,
            customQueryNotes: customQueryMatch.notes || ''
        };
    }

    // ===== שלב 4: LOCAL PASS - לוגיקה מיוחדת למקורות היפר-מקומיים =====
    // מקורות מקומיים לא צריכים הצלבת מיקום - רק מילת אירוע ברמה 3+
    if (isHyperLocal) {
        return analyzeHyperLocalContent(text, sourceName);
    }

    // ===== מכאן והלאה: לוגיקה מחמירה למקורות כלליים (Google/X/Nitter) =====
    // חובה: מיקום P1/P2/P3 + מילת אנשים + מילת אלימות (Triple Rule)

    let status = 'not_relevant';
    let location = null;
    let locationHe = null;
    let locationData = null;
    let eventCategory = null;
    let urgencyScore = 1;
    let colorCode = 'gray';
    let priority = null;
    let distanceFromMeitzad = null;

    // פונקציית עזר לבדיקת מיקום בטקסט (ערבית + עברית)
    function checkLocationInText(loc) {
        if (text.includes(loc.ar)) return true;
        if (loc.he && text.includes(loc.he)) return true;
        if (loc.altHe && text.includes(loc.altHe)) return true;
        return false;
    }

    // ===== שלב 4: בדיקת מיקומים =====

    // Check P1 locations
    let isP1Location = false;
    for (const loc of PRIORITY_1_LOCATIONS) {
        if (checkLocationInText(loc)) {
            if (!isWithinRange(loc)) {
                console.log(`⛔ Rejected (>${MAX_DISTANCE_KM}km): ${loc.en}`);
                continue;
            }
            isP1Location = true;
            location = loc.en;
            locationHe = loc.he;
            locationData = loc;
            priority = 1;
            distanceFromMeitzad = haversineDistance(MEITZAD_CENTER.lat, MEITZAD_CENTER.lon, loc.lat, loc.lon);
            status = 'high_priority';
            break;
        }
    }

    // Check P2 locations
    let isP2Location = false;
    if (!isP1Location) {
        for (const loc of PRIORITY_2_LOCATIONS) {
            if (checkLocationInText(loc)) {
                if (!isWithinRange(loc)) {
                    console.log(`⛔ Rejected (>${MAX_DISTANCE_KM}km): ${loc.en}`);
                    continue;
                }
                isP2Location = true;
                location = loc.en;
                locationHe = loc.he;
                locationData = loc;
                priority = 2;
                distanceFromMeitzad = haversineDistance(MEITZAD_CENTER.lat, MEITZAD_CENTER.lon, loc.lat, loc.lon);
                break;
            }
        }
    }

    // Check P3 locations
    let isP3Location = false;
    if (!isP1Location && !isP2Location) {
        for (const loc of PRIORITY_3_LOCATIONS) {
            if (checkLocationInText(loc)) {
                if (!isWithinRange(loc)) {
                    console.log(`⛔ Rejected (>${MAX_DISTANCE_KM}km): ${loc.en}`);
                    continue;
                }
                isP3Location = true;
                location = loc.en;
                locationHe = loc.he;
                locationData = loc;
                priority = 3;
                distanceFromMeitzad = haversineDistance(MEITZAD_CENTER.lat, MEITZAD_CENTER.lon, loc.lat, loc.lon);
                break;
            }
        }
    }

    // תנאי 1: אם לא נמצא מיקום רלוונטי - לא רלוונטי
    if (!isP1Location && !isP2Location && !isP3Location) {
        return null;
    }

    // ===== שלב 5: בדיקת אנשים (קבוצה ב') - תנאי משולש =====
    let hasPeopleKeyword = false;
    let foundPeopleWord = null;
    for (const peopleWord of PEOPLE_KEYWORDS) {
        if (text.includes(peopleWord)) {
            hasPeopleKeyword = true;
            foundPeopleWord = peopleWord;
            break;
        }
    }

    // ===== שלב 6: בדיקת אלימות/אירוע (קבוצה ג') - תנאי משולש =====
    let hasViolenceKeyword = false;
    let foundViolenceWord = null;
    for (const violenceWord of VIOLENCE_KEYWORDS) {
        if (text.includes(violenceWord)) {
            hasViolenceKeyword = true;
            foundViolenceWord = violenceWord;
            break;
        }
    }

    // ===== שלב 7: חוק הצירוף המשולש - חובה לכל המיקומים =====
    // חייב: מיקום + אנשים + אלימות
    if (!hasPeopleKeyword || !hasViolenceKeyword) {
        console.log(`📋 Triple condition FAILED for ${location}:`);
        console.log(`   - Location: ✅ ${locationHe}`);
        console.log(`   - People: ${hasPeopleKeyword ? '✅' : '❌'} ${foundPeopleWord || 'לא נמצא'}`);
        console.log(`   - Violence: ${hasViolenceKeyword ? '✅' : '❌'} ${foundViolenceWord || 'לא נמצא'}`);
        return null;
    }

    console.log(`✅ Triple condition PASSED for ${location}:`);
    console.log(`   - Location: ${locationHe}`);
    console.log(`   - People: ${foundPeopleWord}`);
    console.log(`   - Violence: ${foundViolenceWord}`);

    // ===== שלב 8: בדיקת אירועים לקביעת סוג =====
    let eventBoost = 0;

    // בדיקת מילות אירוע סטטיות
    for (const [category, data] of Object.entries(EVENT_KEYWORDS)) {
        for (const keyword of data.keywords) {
            if (text.includes(keyword)) {
                eventCategory = data.he;
                eventBoost = data.urgencyBoost;
                break;
            }
        }
        if (eventCategory) break;
    }

    // בדיקת מילות אירוע דינמיות מ-Firebase (Admin Panel)
    if (!eventCategory) {
        const dynamicEvent = checkDynamicEventKeyword(text);
        if (dynamicEvent) {
            eventCategory = dynamicEvent.category || 'אירוע';
            eventBoost = dynamicEvent.urgency || 3;
            console.log(`📌 Found DYNAMIC event keyword: "${dynamicEvent.keyword}" (${eventCategory}, urgency ${eventBoost})`);
        }
    }

    // אם לא נמצאה קטגוריית אירוע ספציפית, השתמש במילת האלימות
    if (!eventCategory) {
        eventCategory = foundViolenceWord;
        eventBoost = 3;
    }

    // ===== שלב 7: קביעת צבע ודחיפות לפי הכללים =====

    // אדום (5): P1 + אירוע ירי/מטען, או חדירה ליישוב
    if (isP1Location && eventCategory && eventBoost >= 5) {
        urgencyScore = 5;
        colorCode = 'red';
        status = 'critical';
    }
    // בדיקת חדירה ליישוב
    else if (text.includes('اقتحام مستوطنة') || text.includes('تسلل') || text.includes('חדירה')) {
        urgencyScore = 5;
        colorCode = 'red';
        status = 'critical';
        if (!eventCategory) eventCategory = 'חדירה ליישוב';
    }
    // כתום (4): פח"ע על ציר 60 או כביש מיצד
    else if (isP3Location && eventCategory && eventBoost >= 3) {
        urgencyScore = 4;
        colorCode = 'orange';
        status = 'high_priority';
    }
    // כתום (4): P1 עם אירוע כלשהו
    else if (isP1Location && eventCategory) {
        urgencyScore = 4;
        colorCode = 'orange';
        status = 'high_priority';
    }
    // צהוב (3): פעילות צבאית משמעותית בסעיר/שיוח/בית פג'אר
    else if (isP2Location && eventCategory && ['פשיטה', 'מעצר', 'סריקות', 'עימותים'].includes(eventCategory)) {
        urgencyScore = 3;
        colorCode = 'yellow';
        status = 'relevant';
    }
    // כחול (2): דיווחי תנועה/נוכחות חשודה
    else if (eventCategory && ['עומס תנועה בטחוני', 'פעילות חשודה', 'מחסום'].includes(eventCategory)) {
        urgencyScore = 2;
        colorCode = 'blue';
        status = 'relevant';
    }
    // P1 ללא אירוע - עדיין רלוונטי (כתום)
    else if (isP1Location && !eventCategory) {
        urgencyScore = 4;
        colorCode = 'orange';
        eventCategory = 'אזכור מיקום קריטי';
        status = 'high_priority';
    }
    // ברירת מחדל לP2/P3 עם אירוע
    else if (eventCategory) {
        urgencyScore = Math.min(5, 2 + Math.floor(eventBoost / 2));
        colorCode = urgencyScore >= 4 ? 'orange' : urgencyScore >= 3 ? 'yellow' : 'blue';
        status = 'relevant';
    }

    if (status === 'not_relevant') {
        return null;
    }

    // קביעת פעולה מומלצת
    const recommendedAction = getRecommendedAction(urgencyScore);

    return {
        status: status,
        priority: priority,
        urgency: urgencyScore,
        colorCode: colorCode,
        location: location,
        locationHe: locationHe,
        eventCategory: eventCategory,
        recommendedAction: recommendedAction,
        distanceKm: distanceFromMeitzad ? Math.round(distanceFromMeitzad * 10) / 10 : 0
    };
}

function getRecommendedAction(urgency) {
    switch(urgency) {
        case 5: return 'התראה מתפרצת מיידית';
        case 4: return 'דיווח דחוף';
        case 3: return 'דיווח שגרתי';
        case 2: return 'עדכון שקט';
        default: return 'ללא התראה';
    }
}

function getColorLabel(colorCode) {
    const labels = {
        'red': 'אדום - רמה 5',
        'orange': 'כתום - רמה 4',
        'yellow': 'צהוב - רמה 3',
        'blue': 'כחול - רמה 2',
        'gray': 'אפור - רמה 1'
    };
    return labels[colorCode] || 'אפור - רמה 1';
}

// ==========================================
// FIREBASE & TRANSLATE
// ==========================================

function initFirebase() {
    if (!process.env.FIREBASE_SERVICE_ACCOUNT) {
        throw new Error('FIREBASE_SERVICE_ACCOUNT environment variable is not set. Please configure the secret in GitHub repository settings.');
    }

    let serviceAccount;
    try {
        serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
    } catch (error) {
        throw new Error(`Invalid FIREBASE_SERVICE_ACCOUNT JSON: ${error.message}`);
    }

    admin.initializeApp({
        credential: admin.credential.cert(serviceAccount),
        databaseURL: 'https://hagana-dept-site-default-rtdb.europe-west1.firebasedatabase.app'
    });
    return admin.database();
}

function initTranslate() {
    if (GOOGLE_TRANSLATE_KEY && GOOGLE_TRANSLATE_KEY !== 'use-service-account') {
        return new Translate({ key: GOOGLE_TRANSLATE_KEY });
    }
    return null; // Use free translation
}

// Free Google Translate (no API key required)
async function freeTranslate(text, targetLang = 'he') {
    if (!text) return text;
    try {
        const url = `https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl=${targetLang}&dt=t&q=${encodeURIComponent(text)}`;
        const response = await fetch(url);
        const data = await response.json();

        if (data && data[0]) {
            return data[0].map(item => item[0]).join('');
        }
        return text;
    } catch (error) {
        console.error('Free translation error:', error.message);
        return text;
    }
}

async function translateToHebrew(translate, text) {
    if (!text) return text;

    // Try paid API first
    if (translate) {
        try {
            const [translation] = await translate.translate(text, { to: 'he' });
            return translation;
        } catch (error) {
            console.error('Paid translation error:', error.message);
            // Fall back to free translation
        }
    }

    // Use free translation
    return await freeTranslate(text, 'he');
}

// ==========================================
// FETCH FUNCTIONS
// ==========================================

async function fetchTelegramChannel(channelName) {
    const url = `https://t.me/s/${channelName}`;
    console.log(`Fetching Telegram: ${channelName}`);

    try {
        const response = await fetch(url, {
            headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36' }
        });
        const html = await response.text();
        const messages = [];

        const messageBlockRegex = /<div class="tgme_widget_message[^"]*"[^>]*data-post="([^"]+)"[^>]*>([\s\S]*?)<\/div>\s*<\/div>\s*<\/div>/g;

        let blockMatch;
        while ((blockMatch = messageBlockRegex.exec(html)) !== null) {
            const blockHtml = blockMatch[2];

            const textMatch = blockHtml.match(/<div class="tgme_widget_message_text[^"]*"[^>]*>([\s\S]*?)<\/div>/);
            if (!textMatch) continue;

            let text = textMatch[1]
                .replace(/<br\s*\/?>/gi, '\n')
                .replace(/<[^>]+>/g, '')
                .replace(/&nbsp;/g, ' ')
                .replace(/&quot;/g, '"')
                .replace(/&amp;/g, '&')
                .replace(/&lt;/g, '<')
                .replace(/&gt;/g, '>')
                .trim();

            if (text.length < 20) continue;

            let imageUrl = null;
            const imageMatch = blockHtml.match(/background-image:url\('([^']+)'\)/);
            if (imageMatch) imageUrl = imageMatch[1];
            if (!imageUrl) {
                const imgMatch = blockHtml.match(/<img[^>]+src="([^"]+)"/);
                if (imgMatch) imageUrl = imgMatch[1];
            }

            const dateMatch = blockHtml.match(/<time[^>]*datetime="([^"]+)"/);
            const pubDate = dateMatch ? new Date(dateMatch[1]).getTime() : Date.now();

            const linkMatch = blockHtml.match(/<a class="tgme_widget_message_date"[^>]*href="([^"]+)"/);
            const postUrl = linkMatch ? linkMatch[1] : `https://t.me/${channelName}`;

            messages.push({
                text: text,
                url: postUrl,
                source: `Telegram: ${channelName}`,
                pubDate: pubDate,
                imageUrl: imageUrl
            });
        }

        // Fallback parsing
        if (messages.length === 0) {
            const messageRegex = /<div class="tgme_widget_message_text[^"]*"[^>]*>([\s\S]*?)<\/div>/g;
            const dateRegex = /<time[^>]*datetime="([^"]+)"[^>]*>/g;
            const linkRegex = /<a class="tgme_widget_message_date"[^>]*href="([^"]+)"/g;

            let match;
            const texts = [], dates = [], links = [];

            while ((match = messageRegex.exec(html)) !== null) {
                let text = match[1]
                    .replace(/<br\s*\/?>/gi, '\n')
                    .replace(/<[^>]+>/g, '')
                    .replace(/&nbsp;/g, ' ')
                    .replace(/&quot;/g, '"')
                    .replace(/&amp;/g, '&')
                    .trim();
                if (text.length > 20) texts.push(text);
            }

            while ((match = dateRegex.exec(html)) !== null) {
                dates.push(new Date(match[1]).getTime());
            }

            while ((match = linkRegex.exec(html)) !== null) {
                links.push(match[1]);
            }

            for (let i = 0; i < Math.min(texts.length, 10); i++) {
                messages.push({
                    text: texts[i],
                    url: links[i] || `https://t.me/${channelName}`,
                    source: `Telegram: ${channelName}`,
                    pubDate: dates[i] || Date.now(),
                    imageUrl: null
                });
            }
        }

        console.log(`Found ${messages.length} messages from ${channelName}`);
        return messages.slice(0, 10);

    } catch (error) {
        console.error('Telegram error:', error.message);
        return [];
    }
}

async function fetchGoogleNews(query) {
    const encodedQuery = encodeURIComponent(query);
    const url = `https://news.google.com/rss/search?q=${encodedQuery}&hl=ar&gl=PS&ceid=PS:ar`;
    console.log(`Fetching Google News: ${query}`);

    try {
        const response = await fetch(url, {
            headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36' }
        });
        const xml = await response.text();
        const result = await parseXml(xml);

        const items = result?.rss?.channel?.[0]?.item || [];
        const messages = [];

        for (const item of items.slice(0, 5)) {
            const title = item.title?.[0] || '';
            const description = item.description?.[0] || '';
            const link = item.link?.[0] || '';
            const pubDate = item.pubDate?.[0] ? new Date(item.pubDate[0]).getTime() : Date.now();
            const source = item.source?.[0]?._ || 'Google News';

            const text = `${title}\n${description}`.replace(/<[^>]+>/g, '').trim();

            if (text.length > 20) {
                messages.push({
                    text: text,
                    url: link,
                    source: `Google News: ${source}`,
                    pubDate: pubDate,
                    imageUrl: null
                });
            }
        }

        console.log(`Found ${messages.length} articles for "${query}"`);
        return messages;

    } catch (error) {
        console.error('Google News error:', error.message);
        return [];
    }
}

// ==========================================
// NITTER RSS (גיבוי - X/Twitter)
// ==========================================

async function fetchNitterSearch(searchQuery) {
    const encodedQuery = encodeURIComponent(searchQuery);

    // נסה כל instance עד שאחד עובד
    for (const instance of NITTER_INSTANCES) {
        // דלג על instances שנכשלו יותר מדי פעמים
        if (nitterFailures[instance] >= MAX_NITTER_FAILURES) {
            continue;
        }

        const url = `https://${instance}/search/rss?f=tweets&q=${encodedQuery}`;
        console.log(`🐦 Trying Nitter (${instance}): ${searchQuery}`);

        try {
            const controller = new AbortController();
            const timeout = setTimeout(() => controller.abort(), 10000); // 10 sec timeout

            const response = await fetch(url, {
                headers: {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                    'Accept': 'application/rss+xml, application/xml, text/xml'
                },
                signal: controller.signal
            });

            clearTimeout(timeout);

            if (!response.ok) {
                throw new Error(`HTTP ${response.status}`);
            }

            const xml = await response.text();

            // בדיקה אם קיבלנו XML תקין
            if (!xml.includes('<rss') && !xml.includes('<item>')) {
                throw new Error('Invalid RSS response');
            }

            const result = await parseXml(xml);
            const items = result?.rss?.channel?.[0]?.item || [];
            const messages = [];

            for (const item of items.slice(0, 5)) {
                const title = item.title?.[0] || '';
                const description = item.description?.[0] || '';
                const link = item.link?.[0] || '';
                const pubDate = item.pubDate?.[0] ? new Date(item.pubDate[0]).getTime() : Date.now();

                // 72-hour retention check
                const retentionPeriod = 72 * 60 * 60 * 1000;
                if (pubDate < Date.now() - retentionPeriod) {
                    continue;
                }

                let text = `${title}\n${description}`
                    .replace(/<[^>]+>/g, '')
                    .replace(/&nbsp;/g, ' ')
                    .replace(/&amp;/g, '&')
                    .replace(/&lt;/g, '<')
                    .replace(/&gt;/g, '>')
                    .replace(/&quot;/g, '"')
                    .trim();

                if (text.length > 20) {
                    messages.push({
                        text: text,
                        url: link.replace(instance, 'x.com'), // Convert to real X URL
                        source: `X/Twitter`,
                        pubDate: pubDate,
                        imageUrl: null
                    });
                }
            }

            // Reset failure counter on success
            nitterFailures[instance] = 0;
            console.log(`✅ Nitter (${instance}): Found ${messages.length} tweets`);
            return messages;

        } catch (error) {
            nitterFailures[instance]++;
            const failCount = nitterFailures[instance];

            if (error.name === 'AbortError') {
                console.warn(`⏱️ Nitter timeout (${instance}) [${failCount}/${MAX_NITTER_FAILURES}]`);
            } else if (error.message.includes('429')) {
                console.warn(`🚫 Nitter rate limited (${instance}) [${failCount}/${MAX_NITTER_FAILURES}]`);
            } else {
                console.warn(`⚠️ Nitter error (${instance}): ${error.message} [${failCount}/${MAX_NITTER_FAILURES}]`);
            }

            // המתנה קצרה לפני ניסיון ה-instance הבא
            await new Promise(r => setTimeout(r, 1000));
        }
    }

    console.log(`❌ All Nitter instances failed for: ${searchQuery}`);
    return [];
}

// שאילתות Nitter (ללא site:x.com)
const NITTER_SEARCH_QUERIES = [
    // Meitzad/Asfar + settlers
    'أصفر مستوطنين',
    'أصفر قطعان',
    'اصفر مستوطنين',
    // Other queries
    'أصفر إطلاق نار',
    'سعير مواجهات',
    'الشيوخ جيش',
    'מיצד ירי',
    'גוש עציון פיגוע',
];

// ==========================================
// PROCESS & SAVE
// ==========================================

async function processMessage(db, translate, message) {
    const newsRef = db.ref('auto-news');

    // Retention: 72 hours only
    const retentionPeriod = 72 * 60 * 60 * 1000; // 72 hours in ms
    const cutoffTime = Date.now() - retentionPeriod;

    if (message.pubDate && message.pubDate < cutoffTime) {
        return null;
    }

    // Check duplicates
    const snapshot = await newsRef.orderByChild('sourceUrl').equalTo(message.url).once('value');
    if (snapshot.exists()) return null;

    // Analyze (מעביר URL + שם מקור לסינון מבוסס-מקור)
    const analysis = analyzeContent(message.text, message.url, message.source);
    if (!analysis) {
        console.log('Skipped (not relevant):', message.text.substring(0, 40) + '...');
        return null;
    }

    if (analysis.status === 'ignore') {
        console.log(`Skipped (${analysis.reason}):`, message.text.substring(0, 40) + '...');
        return null;
    }

    // Translate if Arabic
    console.log(`[${analysis.colorCode.toUpperCase()}] [${analysis.urgency}/5] Processing...`);
    let translatedText = message.text;
    let originalLang = 'he';

    if (/[\u0600-\u06FF]/.test(message.text)) {
        translatedText = await translateToHebrew(translate, message.text);
        originalLang = 'ar';
    }

    const firstLine = translatedText.split('\n')[0];
    const title = firstLine.length > 100 ? firstLine.substring(0, 100) + '...' : firstLine;

    // Calculate expiry date (72 hours from publish)
    const expiryDate = message.pubDate + retentionPeriod;

    const newsItem = {
        // Content
        title: title,
        summary: translatedText,
        originalText: message.text,

        // Metadata
        source: message.source,
        sourceUrl: message.url,
        originalLang: originalLang,
        fetchedAt: Date.now(),
        publishedAt: message.pubDate,
        imageUrl: message.imageUrl || '',

        // OSINT Analysis
        status: analysis.status,
        priority: analysis.priority || 0,
        location: analysis.location || '',
        locationHe: analysis.locationHe || '',
        eventCategory: analysis.eventCategory || '',
        urgencyScore: analysis.urgency,
        colorCode: analysis.colorCode,
        colorLabel: getColorLabel(analysis.colorCode),
        recommendedAction: analysis.recommendedAction || '',
        distanceFromMeitzad: analysis.distanceKm || 0,
        expiryDate: expiryDate,

        // מבנה JSON לפי מפרט v3
        language: originalLang === 'ar' ? 'Arabic' : 'Hebrew',
        retention: `Delete in ${Math.round((expiryDate - Date.now()) / (60 * 60 * 1000))} hours`,

        // Source-Aware Filtering
        isHyperLocal: analysis.isHyperLocal || false,
        hyperLocalSource: analysis.hyperLocalSource || '',

        // Bypass Keywords
        isBypass: analysis.isBypass || false,
        bypassKeyword: analysis.bypassKeyword || '',

        // Custom Queries from Admin Panel
        isCustomQuery: analysis.isCustomQuery || false,
        customQueryText: analysis.customQueryText || '',
        customQueryNotes: analysis.customQueryNotes || ''
    };

    const newRef = await newsRef.push(newsItem);

    const colorEmojis = { red: '🔴', orange: '🟠', yellow: '🟡', blue: '🔵', gray: '⚪' };
    const emoji = colorEmojis[analysis.colorCode] || '⚪';
    console.log(`${emoji} Saved [${analysis.urgency}/5]: ${newsItem.title.substring(0, 50)}...`);

    return newRef.key;
}

// Retention: Delete news older than 72 hours
async function cleanOldNews(db) {
    const retentionPeriod = 72 * 60 * 60 * 1000; // 72 hours
    const cutoffTime = Date.now() - retentionPeriod;
    const newsRef = db.ref('auto-news');

    const oldNews = await newsRef.orderByChild('publishedAt').endAt(cutoffTime).once('value');

    let count = 0;
    const updates = {};
    oldNews.forEach(child => { updates[child.key] = null; count++; });

    if (count > 0) {
        await newsRef.update(updates);
        console.log(`🗑️ Cleaned ${count} articles older than 72 hours`);
    } else {
        console.log('No old articles to clean');
    }
}

// ==========================================
// DYNAMIC CONFIG FROM FIREBASE (Admin Panel)
// הגדרות דינמיות - נטענות מ-Firebase ומשלימות את ברירות המחדל
// ==========================================

let DYNAMIC_TELEGRAM_CHANNELS = [];
let DYNAMIC_EVENT_KEYWORDS = [];
let DYNAMIC_NOISE_KEYWORDS = [];
let DYNAMIC_LOCATION_FILTERS = [];
let DYNAMIC_GLOBAL_NOISE = [];

async function fetchDynamicConfig(db) {
    console.log('\n=== FETCHING DYNAMIC CONFIG FROM FIREBASE ===');

    try {
        // טעינת ערוצי טלגרם
        const telegramSnap = await db.ref('config/telegram-channels').once('value');
        if (telegramSnap.exists()) {
            DYNAMIC_TELEGRAM_CHANNELS = Object.values(telegramSnap.val());
            console.log(`📡 Loaded ${DYNAMIC_TELEGRAM_CHANNELS.length} dynamic Telegram channels`);
        }

        // טעינת מילות אירוע
        const eventSnap = await db.ref('config/event-keywords').once('value');
        if (eventSnap.exists()) {
            DYNAMIC_EVENT_KEYWORDS = Object.values(eventSnap.val());
            console.log(`⚡ Loaded ${DYNAMIC_EVENT_KEYWORDS.length} dynamic event keywords`);
        }

        // טעינת מילות רעש
        const noiseSnap = await db.ref('config/noise-keywords').once('value');
        if (noiseSnap.exists()) {
            DYNAMIC_NOISE_KEYWORDS = Object.values(noiseSnap.val());
            console.log(`🚫 Loaded ${DYNAMIC_NOISE_KEYWORDS.length} dynamic noise keywords`);
        }

        // טעינת מיקומים לסינון
        const locationSnap = await db.ref('config/location-filters').once('value');
        if (locationSnap.exists()) {
            DYNAMIC_LOCATION_FILTERS = Object.values(locationSnap.val());
            console.log(`📍 Loaded ${DYNAMIC_LOCATION_FILTERS.length} dynamic location filters`);
        }

        // טעינת רעש גלובלי
        const globalSnap = await db.ref('config/global-noise').once('value');
        if (globalSnap.exists()) {
            DYNAMIC_GLOBAL_NOISE = Object.values(globalSnap.val());
            console.log(`🌍 Loaded ${DYNAMIC_GLOBAL_NOISE.length} dynamic global noise keywords`);
        }

    } catch (error) {
        console.error('Error fetching dynamic config:', error);
    }
}

// פונקציות לבדיקת מילים דינמיות
function isDynamicTelegramChannel(source) {
    if (!source || DYNAMIC_TELEGRAM_CHANNELS.length === 0) return false;
    const sourceLower = source.toLowerCase();
    return DYNAMIC_TELEGRAM_CHANNELS.some(ch => sourceLower.includes(ch.toLowerCase()));
}

function checkDynamicEventKeyword(text) {
    if (!text || DYNAMIC_EVENT_KEYWORDS.length === 0) return null;
    for (const event of DYNAMIC_EVENT_KEYWORDS) {
        if (text.includes(event.keyword)) {
            return event;
        }
    }
    return null;
}

function containsDynamicNoiseKeyword(text) {
    if (!text || DYNAMIC_NOISE_KEYWORDS.length === 0) return false;
    return DYNAMIC_NOISE_KEYWORDS.some(kw => text.includes(kw));
}

function containsDynamicLocationFilter(text) {
    if (!text || DYNAMIC_LOCATION_FILTERS.length === 0) return false;
    return DYNAMIC_LOCATION_FILTERS.some(loc => text.includes(loc));
}

function containsDynamicGlobalNoise(text) {
    if (!text || DYNAMIC_GLOBAL_NOISE.length === 0) return false;
    return DYNAMIC_GLOBAL_NOISE.some(kw => text.includes(kw));
}

// ==========================================
// BYPASS KEYWORDS FROM FIREBASE (Admin Panel)
// מילות עקיפה - עוקפות את כל התנאים האחרים
// ==========================================

let BYPASS_KEYWORDS = []; // יטען מ-Firebase
let CUSTOM_TELEGRAM_QUERIES = []; // שאילתות טלגרם מותאמות מהניהול

async function fetchBypassKeywords(db) {
    console.log('\n=== FETCHING BYPASS KEYWORDS FROM FIREBASE ===');
    try {
        const snapshot = await db.ref('bypass-keywords').orderByChild('active').equalTo(true).once('value');

        if (!snapshot.exists()) {
            console.log('No bypass keywords found in Firebase');
            return [];
        }

        const keywords = [];
        snapshot.forEach(child => {
            const kw = child.val();
            keywords.push({
                keyword: kw.keyword,
                urgency: kw.urgency || 4,
                note: kw.note || ''
            });
            console.log(`⚡ Bypass keyword: "${kw.keyword}" (urgency: ${kw.urgency})`);
        });

        console.log(`Found ${keywords.length} active bypass keywords`);
        return keywords;

    } catch (error) {
        console.error('Error fetching bypass keywords:', error);
        return [];
    }
}

/**
 * בודק אם טקסט מכיל מילת עקיפה
 * @param {string} text - הטקסט לבדיקה
 * @returns {object|null} - אם נמצאה מילת עקיפה, מחזיר את המידע שלה
 */
function checkBypassKeyword(text) {
    if (!text || BYPASS_KEYWORDS.length === 0) return null;

    for (const bypass of BYPASS_KEYWORDS) {
        if (text.includes(bypass.keyword)) {
            console.log(`⚡ BYPASS MATCH: "${bypass.keyword}" found!`);
            return bypass;
        }
    }
    return null;
}

// מילות אירוע בטחוני וקרקעי - חייבות להופיע יחד עם שאילתה מותאמת
const SECURITY_EVENT_KEYWORDS = [
    // ירי/טרור
    'إطلاق نار', 'اطلاق نار', 'رصاص', 'ירי', 'قنص',
    'طعن', 'דקירה', 'سكين',
    'دهس', 'דריסה',
    'عملية', 'פיגוע',
    'عبوة', 'מטען', 'كوع', 'انفجار',
    // מתנחלים
    'مستوطنين', 'مستوطنون', 'قطعان', 'מתנחלים',
    'اعتداء مستوطنين', 'هجوم مستوطنين', 'תקיפת מתנחלים',
    // פשיטות/מעצרים
    'اقتحام', 'פשיטה', 'مداهمة',
    'اعتقال', 'מעצר', 'معتقل',
    // עימותים
    'مواجهات', 'اشتباك', 'עימותים',
    'حجارة', 'אבנים', 'رشق',
    'مولتوف', 'בקבוק תבערה',
    // חדירה
    'تسلل', 'חדירה', 'اختراق',
    // שריפה/הצתה
    'حريق', 'إحراق', 'שריפה', 'הצתה',
    // פציעה/הריגה
    'إصابة', 'جريح', 'شهيد', 'פצוע', 'נפגע', 'הרוג',
    // צבא
    'جيش', 'צבא', 'جنود', 'חיילים', 'قوات',
    'جيبات', 'آليات عسكرية',
    // === קרקעות וחיכוך (דגש מיוחד) ===
    'زراعة أشجار', 'زراعة', 'غرس', 'שתילה',
    'حراثة', 'فلاحة', 'جرار', 'חריש',
    'اقتحام أرض', 'استيلاء', 'סיפוח', 'פלישה',
    'بناء غير قانوني', 'كرفان', 'خيمة', 'מבנה',
    'سياج', 'تسييج', 'גידור', 'أسلاك',
    // הפגנות
    'مسيرة', 'مظاهرة', 'احتجاج', 'צעדה', 'הפגנה'
];

/**
 * בודק אם טקסט תואם לשאילתה מותאמת מהניהול
 * חייב לכלול גם את מילת החיפוש וגם מילת אירוע בטחוני
 * @param {string} text - הטקסט לבדיקה
 * @returns {object|null} - אם נמצאה התאמה, מחזיר את פרטי השאילתה
 */
function checkCustomQueryMatch(text) {
    if (!text || CUSTOM_TELEGRAM_QUERIES.length === 0) return null;

    for (const query of CUSTOM_TELEGRAM_QUERIES) {
        if (text.includes(query.text)) {
            // בדיקה נוספת - חייבת להיות גם מילת אירוע בטחוני
            const hasSecurityEvent = SECURITY_EVENT_KEYWORDS.some(kw => text.includes(kw));

            if (hasSecurityEvent) {
                console.log(`🎯 CUSTOM QUERY MATCH: "${query.text}" + security event (priority: ${query.priority})`);
                return query;
            } else {
                console.log(`⚠️ Custom query "${query.text}" found but NO security event - skipping`);
            }
        }
    }
    return null;
}

// ==========================================
// CUSTOM QUERIES FROM FIREBASE
// ==========================================

async function fetchCustomQueries(db) {
    console.log('\n=== FETCHING CUSTOM QUERIES FROM FIREBASE ===');
    try {
        const snapshot = await db.ref('search-queries').orderByChild('active').equalTo(true).once('value');

        if (!snapshot.exists()) {
            console.log('No custom queries found in Firebase');
            return { google: [], twitter: [], telegram: [] };
        }

        const googleQueries = [];
        const twitterQueries = [];
        const telegramQueries = [];

        snapshot.forEach(child => {
            const query = child.val();
            const sources = [];
            if (query.sources?.google) sources.push('Google');
            if (query.sources?.twitter) sources.push('Twitter');
            if (query.sources?.telegram) sources.push('Telegram');

            console.log(`✅ Custom query: "${query.text}"`);
            console.log(`   Priority: ${query.priority}, Category: ${query.category}`);
            console.log(`   Sources: ${sources.join(', ') || 'none'}`);

            if (query.sources?.google) {
                googleQueries.push({
                    text: query.text,
                    priority: query.priority,
                    category: query.category,
                    notes: query.notes || ''
                });
            }
            if (query.sources?.twitter) {
                twitterQueries.push({
                    text: `site:x.com ${query.text}`,
                    priority: query.priority,
                    category: query.category,
                    notes: query.notes || ''
                });
            }
            if (query.sources?.telegram) {
                // Telegram queries - search term to look for in Telegram content
                telegramQueries.push({
                    text: query.text,
                    priority: query.priority,
                    category: query.category,
                    notes: query.notes || ''
                });
            }
        });

        console.log(`\n📊 Custom Queries Summary:`);
        console.log(`   - Google: ${googleQueries.length} queries`);
        console.log(`   - Twitter: ${twitterQueries.length} queries`);
        console.log(`   - Telegram: ${telegramQueries.length} queries`);

        return { google: googleQueries, twitter: twitterQueries, telegram: telegramQueries };

    } catch (error) {
        console.error('Error fetching custom queries:', error);
        return { google: [], twitter: [], telegram: [] };
    }
}

// ==========================================
// MAIN
// ==========================================

async function main() {
    console.log('==========================================');
    console.log('מערכת "מבט מיצד" - OSINT Security Monitor');
    console.log('גזרת מזרח גוש עציון');
    console.log('Retention: 72 hours');
    console.log('Time:', new Date().toISOString());
    console.log('==========================================');

    if (!process.env.FIREBASE_SERVICE_ACCOUNT) {
        console.error('Missing required environment variable: FIREBASE_SERVICE_ACCOUNT');
        process.exit(1);
    }

    // Log translation mode
    if (GOOGLE_TRANSLATE_KEY) {
        console.log('Translation: Google Cloud API');
    } else {
        console.log('Translation: Free Google Translate');
    }

    const db = initFirebase();
    const translate = initTranslate();

    // Fetch dynamic config from Firebase (Admin Panel settings)
    await fetchDynamicConfig(db);

    // Fetch bypass keywords from Firebase (loaded first - highest priority!)
    BYPASS_KEYWORDS = await fetchBypassKeywords(db);

    // Fetch custom queries from Firebase
    const customQueries = await fetchCustomQueries(db);

    // Store custom Telegram queries globally for use in analyzeContent
    CUSTOM_TELEGRAM_QUERIES = customQueries.telegram || [];
    console.log(`\n📡 Custom Telegram queries loaded for content matching: ${CUSTOM_TELEGRAM_QUERIES.length}`);

    let totalSaved = 0;
    let dynamicTelegramSaved = 0;
    const colorCounts = { red: 0, orange: 0, yellow: 0, blue: 0, gray: 0 };

    // === CLEANUP FIRST ===
    console.log('\n=== CLEANUP (72h retention) ===');
    await cleanOldNews(db);

    // === TELEGRAM ===
    console.log('\n=== TELEGRAM CHANNELS (STATIC) ===');
    for (const channel of TELEGRAM_CHANNELS) {
        console.log(`\n--- ${channel} ---`);
        const messages = await fetchTelegramChannel(channel);

        for (const message of messages) {
            const saved = await processMessage(db, translate, message);
            if (saved) {
                totalSaved++;
                const snapshot = await db.ref(`auto-news/${saved}`).once('value');
                const data = snapshot.val();
                if (data?.colorCode) {
                    colorCounts[data.colorCode]++;
                }
            }
        }

        await new Promise(r => setTimeout(r, 2000));
    }

    // === DYNAMIC TELEGRAM CHANNELS (FROM ADMIN PANEL) ===
    if (DYNAMIC_TELEGRAM_CHANNELS.length > 0) {
        console.log('\n=== TELEGRAM CHANNELS (DYNAMIC FROM ADMIN) ===');
        // Filter out channels already in static list
        const newChannels = DYNAMIC_TELEGRAM_CHANNELS.filter(ch =>
            typeof ch === 'string' && !TELEGRAM_CHANNELS.includes(ch)
        );
        console.log(`Found ${newChannels.length} additional dynamic channels`);

        for (const channel of newChannels) {
            console.log(`\n--- [DYNAMIC] ${channel} ---`);
            const messages = await fetchTelegramChannel(channel);

            for (const message of messages) {
                const saved = await processMessage(db, translate, message);
                if (saved) {
                    totalSaved++;
                    dynamicTelegramSaved++;
                    const snapshot = await db.ref(`auto-news/${saved}`).once('value');
                    const data = snapshot.val();
                    if (data?.colorCode) {
                        colorCounts[data.colorCode]++;
                    }
                }
            }

            await new Promise(r => setTimeout(r, 2000));
        }
        console.log(`📡 Dynamic Telegram Channels: ${dynamicTelegramSaved} saved`);
    }

    // === GOOGLE NEWS ===
    console.log('\n=== GOOGLE NEWS RSS ===');
    for (const query of GOOGLE_NEWS_QUERIES) {
        console.log(`\n--- Query: ${query} ---`);
        const articles = await fetchGoogleNews(query);

        for (const article of articles) {
            const saved = await processMessage(db, translate, article);
            if (saved) {
                totalSaved++;
                const snapshot = await db.ref(`auto-news/${saved}`).once('value');
                const data = snapshot.val();
                if (data?.colorCode) {
                    colorCounts[data.colorCode]++;
                }
            }
        }

        await new Promise(r => setTimeout(r, 1500));
    }

    // === X/TWITTER VIA GOOGLE (site:x.com) ===
    console.log('\n=== X/TWITTER VIA GOOGLE ===');
    let twitterGoogleSaved = 0;
    for (const query of TWITTER_QUERIES) {
        console.log(`\n--- Query: ${query} ---`);
        const articles = await fetchGoogleNews(query);

        for (const article of articles) {
            const saved = await processMessage(db, translate, article);
            if (saved) {
                totalSaved++;
                twitterGoogleSaved++;
                const snapshot = await db.ref(`auto-news/${saved}`).once('value');
                const data = snapshot.val();
                if (data?.colorCode) {
                    colorCounts[data.colorCode]++;
                }
            }
        }

        await new Promise(r => setTimeout(r, 1500));
    }
    console.log(`🐦 X/Twitter via Google: ${twitterGoogleSaved} saved`);

    // === NITTER RSS (BACKUP) ===
    console.log('\n=== NITTER RSS (BACKUP) ===');
    let nitterSaved = 0;
    for (const query of NITTER_SEARCH_QUERIES) {
        console.log(`\n--- Query: ${query} ---`);
        const tweets = await fetchNitterSearch(query);

        for (const tweet of tweets) {
            const saved = await processMessage(db, translate, tweet);
            if (saved) {
                totalSaved++;
                nitterSaved++;
                const snapshot = await db.ref(`auto-news/${saved}`).once('value');
                const data = snapshot.val();
                if (data?.colorCode) {
                    colorCounts[data.colorCode]++;
                }
            }
        }

        await new Promise(r => setTimeout(r, 2000)); // המתנה ארוכה יותר ל-Nitter
    }
    console.log(`🐦 Nitter RSS: ${nitterSaved} saved`);

    // === CUSTOM QUERIES FROM ADMIN ===
    console.log('\n=== CUSTOM QUERIES (FROM ADMIN PANEL) ===');
    let customSaved = 0;

    // Custom Google queries
    if (customQueries.google.length > 0) {
        console.log(`\n--- Custom Google Queries (${customQueries.google.length}) ---`);
        for (const queryObj of customQueries.google) {
            console.log(`\n🔍 Custom: "${queryObj.text}" (priority: ${queryObj.priority})`);
            const articles = await fetchGoogleNews(queryObj.text);

            for (const article of articles) {
                // Add priority boost from custom query
                article.customPriorityBoost = queryObj.priority;
                const saved = await processMessage(db, translate, article);
                if (saved) {
                    totalSaved++;
                    customSaved++;
                    const snapshot = await db.ref(`auto-news/${saved}`).once('value');
                    const data = snapshot.val();
                    if (data?.colorCode) {
                        colorCounts[data.colorCode]++;
                    }
                }
            }

            await new Promise(r => setTimeout(r, 1500));
        }
    }

    // Custom Twitter queries
    if (customQueries.twitter.length > 0) {
        console.log(`\n--- Custom Twitter Queries (${customQueries.twitter.length}) ---`);
        for (const queryObj of customQueries.twitter) {
            console.log(`\n🐦 Custom: "${queryObj.text}" (priority: ${queryObj.priority})`);
            const articles = await fetchGoogleNews(queryObj.text);

            for (const article of articles) {
                article.customPriorityBoost = queryObj.priority;
                const saved = await processMessage(db, translate, article);
                if (saved) {
                    totalSaved++;
                    customSaved++;
                    const snapshot = await db.ref(`auto-news/${saved}`).once('value');
                    const data = snapshot.val();
                    if (data?.colorCode) {
                        colorCounts[data.colorCode]++;
                    }
                }
            }

            await new Promise(r => setTimeout(r, 1500));
        }
    }

    console.log(`📌 Custom Queries: ${customSaved} saved`);

    // === SUMMARY ===
    console.log('\n==========================================');
    console.log('SUMMARY:');
    console.log(`  🔴 אדום (רמה 5): ${colorCounts.red}`);
    console.log(`  🟠 כתום (רמה 4): ${colorCounts.orange}`);
    console.log(`  🟡 צהוב (רמה 3): ${colorCounts.yellow}`);
    console.log(`  🔵 כחול (רמה 2): ${colorCounts.blue}`);
    console.log(`  ⚪ אפור (רמה 1): ${colorCounts.gray}`);
    console.log(`  📊 Total Saved: ${totalSaved}`);
    console.log('Sources breakdown:');
    console.log(`    - Telegram (Static): ${totalSaved - twitterGoogleSaved - nitterSaved - customSaved - dynamicTelegramSaved}`);
    console.log(`    - Telegram (Dynamic/Admin): ${dynamicTelegramSaved}`);
    console.log(`    - Google News: (included above)`);
    console.log(`    - X/Twitter (Google): ${twitterGoogleSaved}`);
    console.log(`    - X/Twitter (Nitter): ${nitterSaved}`);
    console.log(`    - Custom Queries (Admin): ${customSaved}`);
    console.log('Dynamic config loaded:');
    console.log(`    - Dynamic Telegram Channels: ${DYNAMIC_TELEGRAM_CHANNELS.length}`);
    console.log(`    - Dynamic Event Keywords: ${DYNAMIC_EVENT_KEYWORDS.length}`);
    console.log(`    - Dynamic Noise Keywords: ${DYNAMIC_NOISE_KEYWORDS.length}`);
    console.log(`    - Dynamic Location Filters: ${DYNAMIC_LOCATION_FILTERS.length}`);
    console.log(`    - Dynamic Global Noise: ${DYNAMIC_GLOBAL_NOISE.length}`);
    console.log(`    - Bypass Keywords: ${BYPASS_KEYWORDS.length}`);
    console.log(`    - Custom Telegram Queries: ${CUSTOM_TELEGRAM_QUERIES.length}`);
    console.log(`    - Custom Google Queries: ${customQueries.google.length}`);
    console.log(`    - Custom Twitter Queries: ${customQueries.twitter.length}`);
    console.log('==========================================');

    process.exit(0);
}

main().catch(error => {
    console.error('Fatal error:', error);
    process.exit(1);
});
