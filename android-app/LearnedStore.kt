package com.spamshield.ai

import android.content.Context
import org.json.JSONObject

/**
 * Persists learned sender tags and message counts locally on-device using SharedPreferences.
 * No messages or phone numbers ever leave your phone.
 */
object LearnedStore {
    private const val PREFS_NAME = "spamshield_learned_prefs"
    private const val KEY_SENDERS = "senders_json"
    private const val KEY_TOTAL = "total_messages"

    data class SenderPrediction(
        val tag: CallerTag,
        val count: Int
    )

    fun record(context: Context, sender: String, tag: CallerTag) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val total = prefs.getInt(KEY_TOTAL, 0) + 1
        val cleanKey = sender.trim().lowercase()
        val editor = prefs.edit().putInt(KEY_TOTAL, total)

        if (cleanKey.length >= 3 && cleanKey != "unknown") {
            val raw = prefs.getString(KEY_SENDERS, "{}") ?: "{}"
            val map = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
            val entry = map.optJSONObject(cleanKey) ?: JSONObject()
            val prevCount = entry.optInt(tag.name, 0)
            entry.put(tag.name, prevCount + 1)
            map.put(cleanKey, entry)
            editor.putString(KEY_SENDERS, map.toString())
        }
        editor.apply()
    }

    fun predictSender(context: Context, sender: String): SenderPrediction? {
        val cleanKey = sender.trim().lowercase()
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
            SenderPrediction(bestTag, bestCount)
        } else {
            null
        }
    }

    fun totalLearned(context: Context): Int {
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getInt(KEY_TOTAL, 0)
    }

    fun totalSenders(context: Context): Int {
        val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getString(KEY_SENDERS, "{}") ?: "{}"
        return try { JSONObject(raw).length() } catch (_: Exception) { 0 }
    }

    fun reset(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit().clear().apply()
    }
}
