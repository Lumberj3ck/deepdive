package com.deepdive.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.ZoneId
import java.time.ZonedDateTime

class DailyAllowTest {
    private val berlin = ZoneId.of("Europe/Berlin")
    private val tenPmForTwoHours = DailyAllow(startMinute = 22 * 60, durationMinutes = 120, timeZone = "Europe/Berlin")

    private fun at(day: Int, hour: Int, minute: Int): Long =
        ZonedDateTime.of(2026, 12, day, hour, minute, 0, 0, berlin).toInstant().toEpochMilli()

    @Test
    fun windowIsOpenOnlyBetweenStartAndEnd() {
        assertFalse(tenPmForTwoHours.isActiveAt(at(21, 21, 59)))
        assertTrue(tenPmForTwoHours.isActiveAt(at(21, 22, 0)))
        assertTrue(tenPmForTwoHours.isActiveAt(at(21, 23, 59)))
        assertFalse(tenPmForTwoHours.isActiveAt(at(22, 0, 0)))
        assertFalse(tenPmForTwoHours.isActiveAt(at(22, 12, 0)))
    }

    @Test
    fun windowCanRunPastMidnight() {
        val lateWindow = tenPmForTwoHours.copy(startMinute = 23 * 60)
        assertTrue(lateWindow.isActiveAt(at(22, 0, 30)))
        assertFalse(lateWindow.isActiveAt(at(22, 1, 0)))
        assertEquals(60, lateWindow.endMinute)
    }

    @Test
    fun clockTimesRoundTrip() {
        assertEquals("22:00", formatClockTime(22 * 60))
        assertEquals("07:05", formatClockTime(7 * 60 + 5))
        assertEquals(22 * 60, parseClockTime("22:00"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun invalidClockTimeIsRejected() {
        parseClockTime("24:00")
    }

    @Test
    fun dailyAllowIsEncodedAndDecoded() {
        val domains = listOf(
            BlockedDomain("cinejoy.pk", dailyAllow = tenPmForTwoHours),
            BlockedDomain("plain.example"),
        )
        val body = encodePolicyUpdate(7, domains)
        assertTrue(body, body.contains("\"daily_allow\":{"))
        assertTrue(body, body.contains("\"start\":\"22:00\""))
        assertEquals(1, Regex("daily_allow").findAll(body).count())

        val decoded = decodePolicyDocument(body.replace("\"revision\":7", "\"revision\":8"))
        assertEquals(domains, decoded.blockedDomains)
        assertNull(decoded.blockedDomains[1].dailyAllow)
    }
}
