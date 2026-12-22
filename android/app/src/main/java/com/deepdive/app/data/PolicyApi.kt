package com.deepdive.app.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Locale
import javax.net.ssl.HttpsURLConnection

data class PolicyDocument(
    val revision: Long,
    val blockedDomains: List<BlockedDomain>,
)

data class BlockedDomain(
    val domain: String,
    val blockSince: Long = 0,
    val dailyAllow: DailyAllow? = null,
)

/**
 * Lets a blocked domain through every day from [startMinute] (minutes after
 * midnight in [timeZone]) for [durationMinutes]. The window may run past
 * midnight.
 */
data class DailyAllow(
    val startMinute: Int,
    val durationMinutes: Int,
    val timeZone: String,
) {
    val endMinute: Int get() = (startMinute + durationMinutes) % MINUTES_PER_DAY

    companion object {
        const val MINUTES_PER_DAY = 24 * 60
        const val MAX_DURATION_MINUTES = MINUTES_PER_DAY - 1
    }
}

/**
 * Whether the window is open at [epochMillis]. Mirrors the server: a window
 * that started yesterday may still be open after midnight.
 */
fun DailyAllow.isActiveAt(epochMillis: Long): Boolean {
    val zone = runCatching { ZoneId.of(timeZone) }.getOrDefault(ZoneOffset.UTC)
    val now = Instant.ofEpochMilli(epochMillis).atZone(zone)
    for (dayOffset in 0L downTo -1L) {
        val start = now.toLocalDate()
            .plusDays(dayOffset)
            .atTime(startMinute / 60, startMinute % 60)
            .atZone(zone)
        val end = start.plusMinutes(durationMinutes.toLong())
        if (!now.isBefore(start) && now.isBefore(end)) return true
    }
    return false
}

/** Formats minutes after midnight as HH:MM, the server's daily_allow format. */
internal fun formatClockTime(minuteOfDay: Int): String =
    String.format(Locale.ROOT, "%02d:%02d", minuteOfDay / 60, minuteOfDay % 60)

internal fun parseClockTime(value: String): Int {
    val match = Regex("""^(\d{2}):(\d{2})$""").matchEntire(value)
        ?: throw IllegalArgumentException("Invalid time $value")
    val (hours, minutes) = match.destructured
    require(hours.toInt() in 0..23 && minutes.toInt() in 0..59) { "Invalid time $value" }
    return hours.toInt() * 60 + minutes.toInt()
}

class PolicyApiException(message: String) : Exception(message)

interface PolicyApi {
    suspend fun get(config: ServerConfig): PolicyDocument
    suspend fun replace(
        config: ServerConfig,
        revision: Long,
        blockedDomains: List<BlockedDomain>,
    ): PolicyDocument
}

class HttpPolicyApi : PolicyApi {
    override suspend fun get(config: ServerConfig): PolicyDocument = withContext(Dispatchers.IO) {
        execute(config, HttpURLConnection.HTTP_OK, "GET", null)
    }

    override suspend fun replace(
        config: ServerConfig,
        revision: Long,
        blockedDomains: List<BlockedDomain>,
    ): PolicyDocument = withContext(Dispatchers.IO) {
        val body = encodePolicyUpdate(revision, blockedDomains)
        execute(config, HttpURLConnection.HTTP_OK, "PUT", body)
    }

    private fun execute(
        config: ServerConfig,
        expectedStatus: Int,
        method: String,
        body: String?,
    ): PolicyDocument {
        val connection = URL(config.baseUrl + POLICY_PATH).openConnection() as? HttpsURLConnection
            ?: throw PolicyApiException("The policy server must use HTTPS")

        try {
            connection.requestMethod = method
            connection.instanceFollowRedirects = false
            connection.connectTimeout = CONNECT_TIMEOUT_MS
            connection.readTimeout = READ_TIMEOUT_MS
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("Authorization", "Bearer ${config.token}")
            if (body != null) {
                val bytes = body.toByteArray(Charsets.UTF_8)
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                connection.setFixedLengthStreamingMode(bytes.size)
                connection.outputStream.use { it.write(bytes) }
            }

            val status = connection.responseCode
            val responseBody = (if (status in 200..299) connection.inputStream else connection.errorStream)
                ?.bufferedReader()
                ?.use { it.readText() }
                .orEmpty()
            if (status != expectedStatus) {
                throw PolicyApiException(errorMessage(status, responseBody))
            }
            return decodePolicy(responseBody)
        } catch (error: PolicyApiException) {
            throw error
        } catch (error: Exception) {
            throw PolicyApiException(error.message ?: "Could not connect to the policy server")
        } finally {
            connection.disconnect()
        }
    }

    private fun decodePolicy(body: String): PolicyDocument = decodePolicyDocument(body)

    private fun errorMessage(status: Int, body: String): String {
        if (status == HttpURLConnection.HTTP_UNAUTHORIZED) return "The API token was rejected"
        if (status == HttpURLConnection.HTTP_CONFLICT) {
            return "Policies changed on another device. Refresh and try again"
        }
        val serverMessage = runCatching { JSONObject(body).getString("error") }.getOrNull()
        return serverMessage ?: "The policy server returned HTTP $status"
    }

    companion object {
        private const val POLICY_PATH = "/api/v1/policies/domains"
        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val READ_TIMEOUT_MS = 10_000
    }
}

internal fun decodePolicyDocument(body: String): PolicyDocument {
    try {
        val json = JSONObject(body)
        val domains = json.getJSONArray("blocked_domains")
        return PolicyDocument(
            revision = json.getLong("revision"),
            blockedDomains = List(domains.length()) { index ->
                val domain = domains.getJSONObject(index)
                BlockedDomain(
                    domain = domain.getString("domain"),
                    blockSince = domain.getLong("block_since"),
                    dailyAllow = domain.optJSONObject("daily_allow")?.let { allow ->
                        DailyAllow(
                            startMinute = parseClockTime(allow.getString("start")),
                            durationMinutes = allow.getInt("duration_minutes"),
                            timeZone = allow.getString("time_zone"),
                        )
                    },
                )
            },
        )
    } catch (_: Exception) {
        throw PolicyApiException("The server returned an invalid policy response")
    }
}

internal fun encodePolicyUpdate(revision: Long, blockedDomains: List<BlockedDomain>): String {
    val domains = JSONArray()
    blockedDomains.forEach { domain ->
        val json = JSONObject()
            .put("domain", domain.domain)
            .put("block_since", domain.blockSince)
        domain.dailyAllow?.let { allow ->
            json.put(
                "daily_allow",
                JSONObject()
                    .put("start", formatClockTime(allow.startMinute))
                    .put("duration_minutes", allow.durationMinutes)
                    .put("time_zone", allow.timeZone),
            )
        }
        domains.put(json)
    }
    return JSONObject()
        .put("revision", revision)
        .put("blocked_domains", domains)
        .toString()
}
