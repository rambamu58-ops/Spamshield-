package com.spamshield.ai

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.util.Locale

/**
 * Safely inspects links WITHOUT downloading or executing webpages/files (HEAD-only redirect tracing),
 * and optionally calls your SpamShield AI server endpoint for 2-stage Google Search verification.
 * Offline-first by default for Play Store privacy compliance; no API key is stored inside the APK.
 */
object LinkInspector {

    private const val PREFS = "spamshield_settings_prefs"
    private const val KEY_AUTO_DISMISS = "auto_dismiss_phishing"
    private const val KEY_DEEP_RESEARCH = "deep_research_enabled"
    private const val KEY_SPEAK_ALL_SAFE = "speak_all_safe"
    private const val KEY_DISCLOSURE_ACCEPTED = "prominent_disclosure_accepted"
    private const val KEY_SERVER_URL = "research_server_url"

    // Replace with your own custom production domain before publishing commercially
    const val DEFAULT_SERVER_URL = "https://ais-pre-szch7crr4waphi4zanrlgg-433763953523.asia-east1.run.app"
    const val PRIVACY_POLICY_URL = "$DEFAULT_SERVER_URL/privacy"

    fun isDisclosureAccepted(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_DISCLOSURE_ACCEPTED, false)

    fun setDisclosureAccepted(context: Context, accepted: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(KEY_DISCLOSURE_ACCEPTED, accepted).apply()
    }

    fun isSpeakAllSafeEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_SPEAK_ALL_SAFE, true)

    fun setSpeakAllSafeEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(KEY_SPEAK_ALL_SAFE, enabled).apply()
    }

    fun isAutoDismissEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_AUTO_DISMISS, false)

    fun setAutoDismissEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(KEY_AUTO_DISMISS, enabled).apply()
    }

    // Default OFF for Play Store privacy compliance: zero message data leaves the phone unless user opts in
    fun isDeepResearchEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_DEEP_RESEARCH, false)

    fun setDeepResearchEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(KEY_DEEP_RESEARCH, enabled).apply()
    }

    fun getServerUrl(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_SERVER_URL, DEFAULT_SERVER_URL) ?: DEFAULT_SERVER_URL

    fun clearSettings(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().apply()
    }

    /**
     * Safely follows up to 4 HTTP redirects using HEAD requests only (no HTML/JS/file downloads)
     * to reveal the true destination hidden behind shortened links.
     */
    fun resolveRedirects(rawUrl: String): String {
        if (!isDeepResearchEnabledSafeUrl(rawUrl)) return rawUrl
        var current = if (rawUrl.startsWith("http://", true) || rawUrl.startsWith("https://", true)) {
            rawUrl
        } else {
            "https://$rawUrl"
        }

        val initialHost = try {
            (URI(current).host ?: "").lowercase(Locale.ROOT)
        } catch (_: Exception) {
            return rawUrl
        }

        // Skip network hops for already-trusted domains
        if (SpamDetector.isTrustedHost(initialHost)) return current

        for (hop in 0 until 4) {
            var conn: HttpURLConnection? = null
            try {
                val url = URL(current)
                val scheme = url.protocol.lowercase(Locale.ROOT)
                // HTTPS-only safe redirect resolution (cleartext traffic is disabled)
                if (scheme != "https") break

                val httpConn = (url.openConnection() as HttpURLConnection).apply {
                    requestMethod = "HEAD"
                    instanceFollowRedirects = false
                    connectTimeout = 2500
                    readTimeout = 2500
                    setRequestProperty("User-Agent", "SpamShieldAI-LinkInspector/1.0")
                }
                conn = httpConn

                val code = httpConn.responseCode
                if (code in 300..399) {
                    val location = httpConn.getHeaderField("Location") ?: break
                    current = URL(url, location).toString()
                } else {
                    break
                }
            } catch (_: Exception) {
                break
            } finally {
                conn?.disconnect()
            }
        }
        return current
    }

    private fun isDeepResearchEnabledSafeUrl(rawUrl: String): Boolean {
        val trimmed = rawUrl.trim()
        return trimmed.isNotEmpty() && !trimmed.contains(" ")
    }

    data class ServerResearchResult(
        val verdict: Verdict,
        val riskScore: Int,
        val category: String,
        val researchSummary: String,
        val sourceCount: Int
    )

    /**
     * Calls SpamShield AI backend /api/scan-message (Google Search grounding + Gemini)
     * safely over HTTPS without storing any API key on the phone.
     * Only invoked when the user explicitly opts into Deep Web Verification.
     */
    fun callDeepResearch(
        context: Context,
        channel: String,
        sender: String,
        body: String
    ): ServerResearchResult? {
        if (!isDeepResearchEnabled(context)) return null
        val base = getServerUrl(context).trim().trimEnd('/')
        if (!base.startsWith("https://")) return null

        var conn: HttpURLConnection? = null
        return try {
            val endpoint = URL("$base/api/scan-message")
            val httpConn = (endpoint.openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = 6000
                readTimeout = 15000
                setRequestProperty("Content-Type", "application/json")
            }
            conn = httpConn

            val payload = JSONObject().apply {
                put("channel", if (channel in setOf("SMS", "WhatsApp", "Email")) channel else "WhatsApp")
                put("sender", sender)
                put("message", "[$channel] $body".take(3500))
                put("linkReport", JSONArray())
            }

            OutputStreamWriter(httpConn.outputStream, Charsets.UTF_8).use { writer ->
                writer.write(payload.toString())
            }

            if (httpConn.responseCode !in 200..299) return null

            val responseText = BufferedReader(InputStreamReader(httpConn.inputStream, Charsets.UTF_8)).use {
                it.readText()
            }
            val json = JSONObject(responseText)
            val verdictStr = json.optString("verdict", "spam").lowercase(Locale.ROOT)
            val verdict = when (verdictStr) {
                "phishing" -> Verdict.PHISHING
                "safe" -> Verdict.SAFE
                else -> Verdict.SPAM
            }
            val score = json.optInt("riskScore", 50).coerceIn(0, 100)
            val category = json.optString("scamCategory", "Web Check")
            val summary = json.optString("researchSummary", json.optString("summary", ""))
            val sourcesLen = json.optJSONArray("sources")?.length() ?: 0

            ServerResearchResult(verdict, score, category, summary, sourcesLen)
        } catch (_: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }
}
