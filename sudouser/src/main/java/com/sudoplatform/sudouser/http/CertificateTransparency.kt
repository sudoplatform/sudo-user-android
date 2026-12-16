/*
 * Copyright © 2026 Anonyome Labs, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package com.sudoplatform.sudouser.http

import android.content.Context
import com.appmattus.certificatetransparency.cache.DiskCache
import com.appmattus.certificatetransparency.loglist.LogListService
import com.appmattus.certificatetransparency.loglist.RawLogListResult
import java.io.File
import java.io.IOException
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException

/**
 * Helpers for configuring the certificate transparency (CT) log list checking.
 */
internal object CertificateTransparency {
    /**
     * First API level (Android 16) on which this SDK does not apply its own CT checking.
     */
    const val FIRST_UNCHECKED_SDK_INT = 36

    /**
     * Returns true if the SDK should add its CT checking interceptor on a device running [sdkInt].
     */
    fun isCheckingEnabled(sdkInt: Int): Boolean = sdkInt < FIRST_UNCHECKED_SDK_INT

    /**
     * Parses the optional log list effective date from config.
     *
     * @param value ISO-8601 instant, e.g. "2026-11-08T13:44:00Z", or null/blank if not configured.
     * @return the parsed [Instant], or null if not configured.
     * @throws IllegalArgumentException if [value] is set but is not a valid ISO-8601 instant.
     */
    fun parseEffectiveDate(value: String?): Instant? {
        if (value.isNullOrBlank()) return null
        return try {
            Instant.parse(value)
        } catch (e: DateTimeParseException) {
            throw IllegalArgumentException("Invalid CT log list effective date: $value", e)
        }
    }

    private val LOG_LIST_TIMESTAMP_REGEX = Regex("\"log_list_timestamp\"\\s*:\\s*\"([^\"]+)\"")

    /**
     * Reads `log_list_timestamp` from the raw bytes of a `log_list.json`.
     *
     * Only a regex is used so that this works on log lists the CT library itself cannot parse.
     * The result must only be trusted if the bytes have been signature-verified.
     */
    fun parseLogListTimestamp(logListJson: ByteArray): Instant? {
        val value =
            LOG_LIST_TIMESTAMP_REGEX.find(logListJson.toString(Charsets.UTF_8))?.groupValues?.get(1)
                ?: return null
        return try {
            OffsetDateTime.parse(value).toInstant()
        } catch (_: DateTimeParseException) {
            null
        }
    }
}

/**
 * Persistent state for [LogListClock].
 */
internal interface LogListClockStore {
    /** Timestamp of the newest log list the CT library has validated, if any. */
    var anchor: Instant?

    /** When the CT library last started downloading the log list, if ever. */
    var lastRefresh: Instant?
}

internal class SharedPreferencesLogListClockStore(
    context: Context,
) : LogListClockStore {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override var anchor: Instant?
        get() = getInstant(KEY_ANCHOR)
        set(value) = setInstant(KEY_ANCHOR, value)

    override var lastRefresh: Instant?
        get() = getInstant(KEY_LAST_REFRESH)
        set(value) = setInstant(KEY_LAST_REFRESH, value)

    private fun getInstant(key: String): Instant? = if (prefs.contains(key)) Instant.ofEpochMilli(prefs.getLong(key, 0)) else null

    private fun setInstant(
        key: String,
        value: Instant?,
    ) {
        val editor = prefs.edit()
        if (value == null) editor.remove(key) else editor.putLong(key, value.toEpochMilli())
        editor.apply()
    }

    companion object {
        private const val PREFS_NAME = "com.sudoplatform.sudouser.ctloglist"
        private const val KEY_ANCHOR = "anchor"
        private const val KEY_LAST_REFRESH = "lastRefresh"
    }
}

/**
 * The clock passed to the CT library as `now`. The library only uses it to decide whether its
 * cached log list is current, and whether a downloaded or cached list is too old to use. SCT
 * verification uses the real clock.
 *
 * Normally the clock returns the anchor: the timestamp of the newest log list the library has
 * validated (see [AnchoringDiskCache]), or [floor] until one has been validated. The cached list
 * is then always current, so the library neither re-downloads it nor refuses or disables checking
 * because it is old.
 *
 * Once every [refreshInterval] the clock returns real time until the library starts a download
 * (see [RefreshTrackingLogListService]), then returns the anchor again. This makes the library
 * fetch the served log list. If that list is newer and valid it is cached and becomes the anchor;
 * otherwise the library keeps using its cached list.
 *
 * A log list with a timestamp more than [FUTURE_SLACK] after real time never moves the anchor, because
 * the anchor only moves forward and one in the future would make later, genuine lists look old.
 *
 * If there is no anchor or floor, the clock runs [DEFAULT_OFFSET] behind real time, which was the
 * previous behaviour.
 *
 * @param floor anchor to use until a log list has been validated. Must be no more than 70 days
 *  after the timestamp of the log list being served, or new installs will reject it.
 */
internal class LogListClock(
    private val store: LogListClockStore,
    private val floor: Instant?,
    private val realNow: () -> Instant = { Instant.now() },
    private val refreshInterval: Duration = Duration.ofDays(1),
    private val log: (String) -> Unit = {},
) {
    @Synchronized
    fun now(): Instant {
        val anchor = store.anchor ?: floor ?: return realNow().minus(DEFAULT_OFFSET)
        return if (isRefreshDue()) realNow() else anchor
    }

    @Synchronized
    fun onFetchStarted() {
        log("CT log list refresh started")
        store.lastRefresh = realNow()
    }

    @Synchronized
    fun onListValidated(timestamp: Instant) {
        if (timestamp.isAfter(realNow().plus(FUTURE_SLACK))) {
            log("CT log list timestamp $timestamp is in the future, anchor not advanced")
            return
        }
        val current = store.anchor
        if (current == null || timestamp.isAfter(current)) {
            log("CT log list anchor advanced to $timestamp")
            store.anchor = timestamp
        }
    }

    private fun isRefreshDue(): Boolean {
        val last = store.lastRefresh ?: return true
        val now = realNow()
        // A clock that has moved backwards also makes a refresh due.
        return now.isBefore(last) || !now.isBefore(last.plus(refreshInterval))
    }

    companion object {
        val DEFAULT_OFFSET: Duration = Duration.ofDays(14)

        /** How far ahead of real time a log list's timestamp can be and still move the anchor. */
        val FUTURE_SLACK: Duration = Duration.ofDays(1)
    }
}

/**
 * A [DiskCache] that tells [clock] the timestamp of each log list stored in it. The CT library only
 * stores a log list after verifying its signature and checking its age, so the timestamp can be
 * trusted.
 */
internal class AnchoringDiskCache(
    private val delegate: DiskCache,
    private val clock: LogListClock,
) : DiskCache {
    override suspend fun get(): RawLogListResult? = delegate.get()

    override suspend fun set(value: RawLogListResult) {
        delegate.set(value)
        if (value is RawLogListResult.Success) {
            CertificateTransparency.parseLogListTimestamp(value.logList)?.let { clock.onListValidated(it) }
        }
    }
}

/**
 * A [DiskCache] that stores the log list and its signature in [directory], using the same file
 * names as the CT library's own `AndroidDiskCache`. Each file is written to a temporary file and
 * then renamed, so a reader never sees a partly written file. Failures to read or write are not
 * fatal: reading returns null, and a list that can't be written is used for this run only and
 * downloaded again at the next start. A failed write is reported to [warn].
 */
internal class FileDiskCache(
    private val directory: File,
    private val warn: (String) -> Unit = {},
) : DiskCache {
    override suspend fun get(): RawLogListResult? =
        synchronized(LOCK) {
            try {
                RawLogListResult.Success(
                    File(directory, LOG_LIST_FILE).readBytes(),
                    File(directory, SIGNATURE_FILE).readBytes(),
                )
            } catch (ignored: IOException) {
                null
            }
        }

    override suspend fun set(value: RawLogListResult) {
        if (value !is RawLogListResult.Success) return
        synchronized(LOCK) {
            try {
                directory.mkdirs()
                write(File(directory, LOG_LIST_FILE), value.logList)
                write(File(directory, SIGNATURE_FILE), value.signature)
            } catch (e: IOException) {
                warn("CT log list can't be saved in $directory, so it will be downloaded again at the next start: $e")
            }
        }
    }

    private fun write(
        file: File,
        bytes: ByteArray,
    ) {
        val temp = File(file.parentFile, "${file.name}.tmp")
        temp.writeBytes(bytes)
        if (!temp.renameTo(file)) {
            temp.delete()
            throw IOException("Could not replace ${file.name}")
        }
    }

    private companion object {
        const val LOG_LIST_FILE = "loglist.json"
        const val SIGNATURE_FILE = "loglist.sig"
        val LOCK = Any()
    }
}

/**
 * [LogListService] that tells [clock] when the CT library starts a download.
 */
internal class RefreshTrackingLogListService(
    private val delegate: LogListService,
    private val clock: LogListClock,
) : LogListService {
    override suspend fun getLogListZip(): ByteArray {
        clock.onFetchStarted()
        return delegate.getLogListZip()
    }
}
