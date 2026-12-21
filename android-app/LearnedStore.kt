package com.spamshield.ai

import android.content.Context
import org.json.JSONObject
import java.util.Locale
import kotlin.math.ln

/**
 * On-device AI memory & adaptive brain stored strictly in SharedPreferences.
 * Remembers sender reputation AND message keywords per category (Company / Bank,
 * Promotion, Spam, Scam / Phishing, Safe) so new unknown numbers with similar
 * wording are automatically recognized without leaving your phone.
 */
object LearnedStore {
    private const val PREFS_NAME = "spamshield_learned_prefs"
    private const val KEY_SENDERS = "senders_json"
    private const val KEY_TOKENS = "tokens_json"
    private const val KEY_TOTAL = "total_messages"
    private const val KEY_APP_CACHE = "app_cache_json"

    private val stopWords = setOf(
        "the", "and", "for", "are", "but", "not", "you", "all", "can", "was",
        "one", "our", "out", "day", "get", "has", "new", "now", "see", "your",
        "with", "from", "have", "this", "that", "will", "been", "more", "some",
        "they", "were", "what", "when", "just", "only", "dear", "hello", "please",
        "hai", "hain", "aap", "aapka", "aapki", "karo", "kare", "mein", "par",
        "nahi", "aur", "yeh", "woh", "kya", "hoga", "raha", "gaya", "liye",
        "http", "https", "www", "com", "sms", "msg", "rs", "inr"
    )

    data class BrainPrediction(
        val tag: CallerTag,
        val count: Int,
        val source: String
    )

    private fun extractTokens(text: String): List<String> {
        val clean = text.lowercase(Locale.ROOT).replace(Regex("https?://\\S+"), " ")
        return Regex("[a-z0-9]{3,18}")
            .findAll(clean)
            .map { it.value }
            .filter { it !in stopWords && !it.all { ch -> ch.isDigit() } }
            .distinct()
            .take(24)
            .toList()
    }

    fun record(context: Context, sender: String, tag: CallerTag, body: String = "") {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val total = prefs.getInt(KEY_TOTAL, 0) + 1
        val editor = prefs.edit().putInt(KEY_TOTAL, total)

        val cleanKey = sender.trim().lowercase(Locale.ROOT)
        if (cleanKey.length >= 3 && cleanKey != "unknown") {
            val raw = prefs.getString(KEY_SENDERS, "{}") ?: "{}"
            val map = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
            val entry = map.optJSONObject(cleanKey) ?: JSONObject()
            entry.put(tag.name, entry.optInt(tag.name, 0) + 1)
            map.put(cleanKey, entry)
            editor.putString(KEY_SENDERS, map.toString())
        }

        val tokens = extractTokens(body)
        if (tokens.isNotEmpty()) {
            val rawTok = prefs.getString(KEY_TOKENS, "{}") ?: "{}"
            val tokMap = try { JSONObject(rawTok) } catch (_: Exception) { JSONObject() }
            for (tok in tokens) {
                val bucket = tokMap.optJSONObject(tok) ?: JSONObject()
                bucket.put(tag.name, bucket.optInt(tag.name, 0) + 1)
                tokMap.put(tok, bucket)
            }
            if (tokMap.length() <= 500) {
                editor.putString(KEY_TOKENS, tokMap.toString())
            }
        }
        editor.apply()
    }

    fun predictSender(context: Context, sender: String): BrainPrediction? {
        val cleanKey = sender.trim().lowercase(Locale.ROOT)
        if (cleanKey.length < 3) return null
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val raw = prefs.getString(KEY_SENDERS, "{}") ?: "{}"
        val map = try { JSONObject(raw) } catch (_: Exception) { return null }
        val entry = map.optJSONObject(cleanKey) ?: return null

        var bestTag: CallerTag? = null
        var bestCount = 0
        for (tag in CallerTag.values()) {
            val c = entry.optInt(tag.name, 0)
            if (c > bestCount) {
                bestCount = c
                bestTag = tag
            }
        }
        return if (bestTag != null && bestCount >= 2) {
            BrainPrediction(bestTag, bestCount, "sender")
        } else {
            null
        }
    }

    fun predict(context: Context, sender: String, body: String): BrainPrediction? {
        val bySender = predictSender(context, sender)
        if (bySender != null) return bySender

        val tokens = extractTokens(body)
        if (tokens.size < 2) return null

        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val rawTok = prefs.getString(KEY_TOKENS, "{}") ?: "{}"
        val tokMap = try { JSONObject(rawTok) } catch (_: Exception) { return null }
        if (tokMap.length() < 4) return null

        val scores = mutableMapOf<CallerTag, Double>()
        val hits = mutableMapOf<CallerTag, Int>()

        for (tok in tokens) {
            val bucket = tokMap.optJSONObject(tok) ?: continue
            var tokTotal = 0
            for (tag in CallerTag.values()) {
                tokTotal += bucket.optInt(tag.name, 0)
            }
            if (tokTotal < 1) continue

            for (tag in CallerTag.values()) {
                val c = bucket.optInt(tag.name, 0)
                if (c > 0) {
                    val specificity = c.toDouble() / tokTotal.toDouble()
                    scores[tag] = (scores[tag] ?: 0.0) + ln(1.0 + c.toDouble()) * specificity
                    if (specificity >= 0.65) {
                        hits[tag] = (hits[tag] ?: 0) + 1
                    }
                }
            }
        }

        val top = scores.maxByOrNull { it.value } ?: return null
        val topHits = hits[top.key] ?: 0
        return if (top.value >= 1.3 && topHits >= 2) {
            BrainPrediction(top.key, topHits, "keywords")
        } else {
            null
        }
    }

    fun forgetAppTag(context: Context, pkg: String) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val raw = prefs.getString(KEY_APP_CACHE, "{}") ?: "{}"
        val map = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
        if (map.has(pkg)) {
            map.remove(pkg)
            prefs.edit().putString(KEY_APP_CACHE, map.toString()).apply()
        }
    }

    fun totalLearned(context: Context): Int =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getInt(KEY_TOTAL, 0)

    fun totalSenders(context: Context): Int {
        val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getString(KEY_SENDERS, "{}") ?: "{}"
        return try { JSONObject(raw).length() } catch (_: Exception) { 0 }
    }

    fun totalKeywords(context: Context): Int {
        val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getString(KEY_TOKENS, "{}") ?: "{}"
        return try { JSONObject(raw).length() } catch (_: Exception) { 0 }
    }

    fun reset(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit().clear().apply()
    }
}
