/**
 * World News Summarizer - AI-Powered Telegram News Summary
 * סיכום חדשות מערוצי טלגרם עם Gemini AI או Groq
 */

const admin = require('firebase-admin');

// API Keys from environment
const GEMINI_API_KEY = process.env.GEMINI_API_KEY;
const GROQ_API_KEY = process.env.GROQ_API_KEY;

// Telegram channels to summarize (public channels only)
const TELEGRAM_CHANNELS = [
    { name: 'ziv710', displayName: 'זיו - חדשות' },
    { name: 'lelotsenzura', displayName: 'ללא צנזורה' },
    { name: 'US2020US', displayName: 'חדשות ארה"ב' }
];

// ==========================================
// FIREBASE INITIALIZATION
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

// ==========================================
// TELEGRAM FETCHING (Public Channels)
// ==========================================
async function fetchTelegramChannel(channelName, maxMessages = 10) {
    const url = `https://t.me/s/${channelName}`;
    console.log(`Fetching Telegram: ${channelName}`);

    try {
        const response = await fetch(url, {
            headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36' }
        });
        const html = await response.text();
        const messages = [];

        // Extract messages using regex
        const messageBlockRegex = /<div class="tgme_widget_message[^"]*"[^>]*data-post="([^"]+)"[^>]*>([\s\S]*?)<\/div>\s*<\/div>\s*<\/div>/g;
        let match;

        while ((match = messageBlockRegex.exec(html)) !== null && messages.length < maxMessages) {
            const postId = match[1];
            const content = match[2];

            // Extract text
            const textMatch = content.match(/<div class="tgme_widget_message_text[^"]*"[^>]*>([\s\S]*?)<\/div>/);
            if (textMatch) {
                let text = textMatch[1]
                    .replace(/<br\s*\/?>/gi, '\n')
                    .replace(/<[^>]+>/g, '')
                    .replace(/&nbsp;/g, ' ')
                    .replace(/&amp;/g, '&')
                    .replace(/&lt;/g, '<')
                    .replace(/&gt;/g, '>')
                    .replace(/&quot;/g, '"')
                    .trim();

                // Skip very short messages or link-only messages
                if (text.length > 30 && !text.startsWith('http')) {
                    // Extract time
                    const timeMatch = content.match(/<time[^>]*datetime="([^"]+)"/);
                    const timestamp = timeMatch ? new Date(timeMatch[1]).getTime() : Date.now();

                    messages.push({
                        text: text.substring(0, 500), // Limit length
                        url: `https://t.me/${postId}`,
                        source: channelName,
                        timestamp: timestamp
                    });
                }
            }
        }

        console.log(`  Found ${messages.length} messages from ${channelName}`);
        return messages;
    } catch (error) {
        console.error(`Error fetching ${channelName}:`, error.message);
        return [];
    }
}

// ==========================================
// AI SUMMARIZER - Creates the prompt for summarization
// ==========================================
function createSummaryPrompt(messages) {
    const formattedMessages = messages.map((m, i) =>
        `[${i + 1}] (${m.source}): ${m.text}`
    ).join('\n\n');

    return `אתה מנתח חדשות מקצועי. קראת את הפוסטים הבאים מערוצי טלגרם ישראליים:

${formattedMessages}

הנחיות:
- כתוב סיכום של 4-6 משפטים בעברית
- התמקד באירועים והחדשות החשובים ביותר
- אם יש מספר נושאים שונים, תן סקירה קצרה של כל אחד
- השתמש בשפה ברורה ופשוטה
- אל תוסיף דעות או מידע שלא מופיע בפוסטים
- התחל ישירות עם הסיכום, בלי הקדמה כמו "הנה הסיכום"

סיכום:`;
}

// ==========================================
// GEMINI AI SUMMARIZER
// ==========================================
async function summarizeWithGemini(messages) {
    if (!GEMINI_API_KEY) {
        throw new Error('GEMINI_API_KEY not configured');
    }

    const prompt = createSummaryPrompt(messages);
    const url = `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key=${GEMINI_API_KEY}`;

    try {
        const response = await fetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                contents: [{ parts: [{ text: prompt }] }],
                generationConfig: {
                    temperature: 0.3,
                    maxOutputTokens: 600
                }
            })
        });

        const data = await response.json();

        if (data.error) {
            throw new Error(data.error.message);
        }

        const summary = data.candidates?.[0]?.content?.parts?.[0]?.text;

        if (!summary) {
            throw new Error('No summary generated');
        }

        return { summary: summary.trim(), provider: 'Gemini' };
    } catch (error) {
        console.error('Gemini API error:', error.message);
        throw error;
    }
}

// ==========================================
// GROQ AI SUMMARIZER (Fallback)
// ==========================================
async function summarizeWithGroq(messages) {
    if (!GROQ_API_KEY) {
        throw new Error('GROQ_API_KEY not configured');
    }

    const prompt = createSummaryPrompt(messages);
    const url = 'https://api.groq.com/openai/v1/chat/completions';

    try {
        const response = await fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${GROQ_API_KEY}`
            },
            body: JSON.stringify({
                model: 'llama-3.3-70b-versatile',
                messages: [
                    { role: 'user', content: prompt }
                ],
                temperature: 0.3,
                max_tokens: 600
            })
        });

        const data = await response.json();

        if (data.error) {
            throw new Error(data.error.message);
        }

        const summary = data.choices?.[0]?.message?.content;

        if (!summary) {
            throw new Error('No summary generated');
        }

        return { summary: summary.trim(), provider: 'Groq' };
    } catch (error) {
        console.error('Groq API error:', error.message);
        throw error;
    }
}

// ==========================================
// MAIN SUMMARIZER - Tries Gemini first, then Groq
// ==========================================
async function generateSummary(messages) {
    // Try Gemini first
    if (GEMINI_API_KEY) {
        try {
            console.log('Trying Gemini API...');
            return await summarizeWithGemini(messages);
        } catch (error) {
            console.log('Gemini failed, trying fallback...');
        }
    }

    // Try Groq as fallback
    if (GROQ_API_KEY) {
        try {
            console.log('Trying Groq API...');
            return await summarizeWithGroq(messages);
        } catch (error) {
            console.log('Groq also failed');
            throw error;
        }
    }

    throw new Error('No AI API keys configured (GEMINI_API_KEY or GROQ_API_KEY required)');
}

// ==========================================
// MAIN FUNCTION
// ==========================================
async function main() {
    console.log('==========================================');
    console.log('World News Summarizer - Telegram Edition');
    console.log('סיכום חדשות מערוצי טלגרם');
    console.log('==========================================\n');

    // Initialize Firebase
    const db = initFirebase();
    console.log('✅ Firebase initialized\n');

    // Collect messages from all channels
    const allMessages = [];

    console.log('=== FETCHING TELEGRAM CHANNELS ===');
    for (const channel of TELEGRAM_CHANNELS) {
        console.log(`\nChannel: ${channel.displayName} (@${channel.name})`);
        const messages = await fetchTelegramChannel(channel.name, 8);

        for (const msg of messages) {
            msg.displaySource = channel.displayName;
            allMessages.push(msg);
        }

        // Small delay between channels
        await new Promise(r => setTimeout(r, 1000));
    }

    console.log(`\n📰 Total messages collected: ${allMessages.length}`);

    if (allMessages.length === 0) {
        console.log('❌ No messages found, exiting');
        process.exit(1);
    }

    // Sort by timestamp (newest first) and take top 15
    allMessages.sort((a, b) => b.timestamp - a.timestamp);
    const recentMessages = allMessages.slice(0, 15);

    // Summarize with AI (Gemini or Groq fallback)
    console.log('\n=== GENERATING SUMMARY WITH AI ===');
    let summary;
    let provider;
    try {
        const result = await generateSummary(recentMessages);
        summary = result.summary;
        provider = result.provider;
        console.log(`✅ Summary generated successfully (using ${provider})`);
        console.log('\n--- Summary Preview ---');
        console.log(summary);
        console.log('------------------------\n');
    } catch (error) {
        console.error('❌ Failed to generate summary:', error.message);
        process.exit(1);
    }

    // Save to Firebase
    console.log('=== SAVING TO FIREBASE ===');
    const now = Date.now();
    const summaryData = {
        summary: summary,
        generatedAt: now,
        generatedAtISO: new Date(now).toISOString(),
        aiProvider: provider,
        messageCount: recentMessages.length,
        sources: TELEGRAM_CHANNELS.map(c => c.displayName),
        channelLinks: TELEGRAM_CHANNELS.map(c => ({
            name: c.displayName,
            url: `https://t.me/${c.name}`
        })),
        recentPosts: recentMessages.slice(0, 3).map(m => ({
            text: m.text.substring(0, 150) + (m.text.length > 150 ? '...' : ''),
            source: m.displaySource,
            url: m.url
        }))
    };

    try {
        // Save current summary
        await db.ref('world-news-summary/current').set(summaryData);

        // Also save to history (keep last 24 hours)
        const historyRef = db.ref('world-news-summary/history').push();
        await historyRef.set(summaryData);

        // Clean old history (older than 24 hours)
        const cutoff = now - (24 * 60 * 60 * 1000);
        const oldEntries = await db.ref('world-news-summary/history')
            .orderByChild('generatedAt')
            .endAt(cutoff)
            .once('value');

        const updates = {};
        oldEntries.forEach(child => {
            updates[child.key] = null;
        });

        if (Object.keys(updates).length > 0) {
            await db.ref('world-news-summary/history').update(updates);
            console.log(`🗑️ Cleaned ${Object.keys(updates).length} old summaries`);
        }

        console.log('✅ Summary saved to Firebase');
    } catch (error) {
        console.error('❌ Firebase save error:', error.message);
        process.exit(1);
    }

    console.log('\n==========================================');
    console.log('World News Summarizer - Complete');
    console.log('==========================================');

    // Exit cleanly (Firebase keeps connection open otherwise)
    process.exit(0);
}

// Run
main().catch(error => {
    console.error('Fatal error:', error);
    process.exit(1);
});
