# מערכת מודיעין - OSINT Security Monitor

מערכת איסוף מודיעין אוטומטית לגזרת מזרח גוש עציון (מיצד).

## מה המערכת עושה

### 1. סורק חדשות (`news-fetcher.js`)
- סריקת **ערוצי טלגרם** מקומיים (8 ערוצים)
- סריקת **Google News** בערבית ועברית
- **סינון משולש** (מיקום + אנשים + אלימות)
- **סינון רעש** (פרסית, חדשות גלובליות, מסחר)
- **סינון גיאוגרפי** - רק 15 ק"מ ממיצד (Haversine)
- דירוג דחיפות 1-5 עם צבעים (אפור-כחול-צהוב-כתום-אדום)
- שמירה ל-Firebase Realtime Database
- **מדיניות שימור**: 72 שעות בלבד

### 2. מסכם חדשות עולמיות (`world-news-summarizer.js`)
- איסוף מ-3 ערוצי טלגרם ישראליים
- סיכום AI עם **Gemini 2.0 Flash** (fallback: Groq)
- שמירה ל-Firebase כל שעה

## הפעלה

### דרישות
- Node.js >= 18
- Firebase Service Account
- (אופציונלי) Google Translate API Key
- (אופציונלי) Gemini / Groq API Key

### התקנה
```bash
npm install
```

### הרצה ידנית
```bash
# סריקת חדשות מודיעין
npm run fetch

# סיכום חדשות עולמיות
npm run world-news
```

### משתני סביבה (Secrets)
| משתנה | תיאור | חובה |
|-------|--------|------|
| `FIREBASE_SERVICE_ACCOUNT` | Firebase Service Account JSON | כן |
| `GOOGLE_TRANSLATE_KEY` | Google Translate API Key | לא |
| `NEWS_API_KEY` | News API Key | לא |
| `GEMINI_API_KEY` | Google Gemini API Key | לא* |
| `GROQ_API_KEY` | Groq API Key | לא* |

\* לפחות אחד מ-GEMINI/GROQ נדרש לסיכום חדשות

## GitHub Actions

### Fetch News
- רץ כל **10 דקות**
- סורק טלגרם + Google News
- מנתח ומסנן לפי רלוונטיות

### World News Summary
- רץ כל **שעה**
- מסכם חדשות מ-3 ערוצי טלגרם
- יוצר סיכום AI בעברית

## הגדרת Secrets ב-GitHub
1. Settings > Secrets and variables > Actions
2. הוסף את ה-secrets הנדרשים

## מבנה נתונים ב-Firebase

```
auto-news/{id}:
  title: string
  summary: string
  source: string
  urgencyScore: 1-5
  eventCategory: string
  locationHe: string
  imageUrl: string
  publishedAt: timestamp
  fetchedAt: timestamp
  sourceUrl: string
  status: "high_priority" | "relevant"

world-news-summary/current:
  summary: string
  generatedAt: timestamp
  aiProvider: "Gemini" | "Groq"
  sources: string[]
```
