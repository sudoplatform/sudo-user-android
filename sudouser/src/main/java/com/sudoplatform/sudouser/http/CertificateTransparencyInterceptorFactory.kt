/*
 * Copyright © 2026 Anonyome Labs, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package com.sudoplatform.sudouser.http

import android.content.Context
import android.os.Build
import com.appmattus.certificatetransparency.VerificationResult
import com.appmattus.certificatetransparency.cache.AndroidDiskCache
import com.appmattus.certificatetransparency.cache.DiskCache
import com.appmattus.certificatetransparency.certificateTransparencyHostnameVerifier
import com.appmattus.certificatetransparency.certificateTransparencyInterceptor
import com.appmattus.certificatetransparency.datasource.DataSource
import com.appmattus.certificatetransparency.loglist.LogListDataSourceFactory
import com.appmattus.certificatetransparency.loglist.LogListResult
import com.sudoplatform.sudologging.Logger
import okhttp3.Interceptor
import org.json.JSONObject
import java.io.File
import java.time.Instant
import java.util.Locale
import javax.net.ssl.HostnameVerifier

/**
 * Creates the OkHttp network interceptor that Sudo Platform SDKs use for certificate transparency
 * (CT) checking, so that every SDK in an app checks CT the same way and shares one log list.
 *
 * Usage, where `ctLogListServiceConfig` is the [CONFIG_NAMESPACE] section of the Sudo Platform
 * config, or null if there isn't one:
 * ```
 * CertificateTransparencyInterceptorFactory.create(context, ctLogListServiceConfig, logger)
 *     ?.let { okHttpClientBuilder.addNetworkInterceptor(it) }
 * ```
 *
 * The interceptor must be added with `addNetworkInterceptor`, because it inspects the TLS
 * handshake of the connection.
 *
 * Clients that make HTTPS calls with `HttpsURLConnection` instead of OkHttp use
 * [createHostnameVerifier], which checks CT with the same log list as the interceptor:
 * ```
 * CertificateTransparencyInterceptorFactory
 *     .createHostnameVerifier(context, ctLogListServiceConfig, HttpsURLConnection.getDefaultHostnameVerifier(), logger)
 *     ?.let { connection.hostnameVerifier = it }
 * ```
 *
 * Config keys in the [CONFIG_NAMESPACE] section:
 * - [CONFIG_EFFECTIVE_DATE_LOG_LIST_URL] (preferred): base URL serving `log_list.zip` for clients
 *   that honour [CONFIG_LOG_LIST_EFFECTIVE_DATE], such as this factory.
 * - [CONFIG_LOG_LIST_URL] (fallback, may be absent): base URL serving `log_list.zip` for clients on
 *   the old clock (real time minus 14 days). It is only used if
 *   [CONFIG_EFFECTIVE_DATE_LOG_LIST_URL] is missing or blank, which is the case for configs written
 *   before the service published that key. With that fallback, new installs lose CT once the
 *   service stops serving the list at this URL.
 * - The section must have at least one of the two URL keys. If there is no section, Google's log
 *   list ([DEFAULT_LOG_LIST_URL]) is used.
 * - [CONFIG_LOG_LIST_EFFECTIVE_DATE] (optional): ISO-8601 instant, normally the
 *   `log_list_timestamp` of the log list being served. Until a log list has been downloaded and
 *   validated, the CT library treats this as the current time when deciding whether a log list is
 *   too old. It must be no more than 70 days after the served list's timestamp.
 *
 * Behaviour:
 * - [create] and [createHostnameVerifier] return null on Android 16 (API 36) and later, where the SDK
 *   does not apply its own CT checking.
 * - The log list is downloaded at most once a day, during the first HTTPS request after a day has
 *   passed. That request waits for the download.
 * - A newer valid log list from the server replaces the cached one at the next daily download. If
 *   the served list is older, unreadable or unavailable, the cached list keeps being used, however
 *   old it is.
 * - Connections are never refused because of a log list problem. If the library has no usable log
 *   list (for example a new install whose download failed or was rejected), the connection is
 *   allowed without CT checking and a warning is logged. Connections are still refused when the
 *   certificate fails CT checking against a usable list.
 * - Calls with the same URL and effective date share one log list data source per process, so the
 *   interceptor and any hostname verifiers use one log list and one daily download. [create] also
 *   returns the same interceptor for those calls.
 *
 * By default the log list is cached in the CT library's own directory, which other users of the
 * library in the same app also write to. To use a different directory, call [setCacheDirectory]
 * once at app start, before any interceptor or verifier is created. The setting applies to every
 * SDK in the process, so they continue to share one log list.
 *
 * @see LogListClock
 */
object CertificateTransparencyInterceptorFactory {
    /** Name of the Sudo Platform config section holding the CT log list settings. */
    const val CONFIG_NAMESPACE = "ctLogListService"

    /** Config key for the base URL serving `log_list.zip`, for clients on the old clock. */
    const val CONFIG_LOG_LIST_URL = "logListUrl"

    /** Config key for the log list URL for clients that honour [CONFIG_LOG_LIST_EFFECTIVE_DATE]. */
    const val CONFIG_EFFECTIVE_DATE_LOG_LIST_URL = "effectiveDateLogListUrl"

    /** Config key for the optional effective date of the served log list. */
    const val CONFIG_LOG_LIST_EFFECTIVE_DATE = "logListEffectiveDate"

    /** Log list URL used when there is no [CONFIG_NAMESPACE] config section. */
    const val DEFAULT_LOG_LIST_URL = "https://www.gstatic.com/ct/log_list/v3/"

    private data class Key(
        val url: String,
        val effectiveDate: Instant?,
    )

    private val interceptors = mutableMapOf<Key, Interceptor>()
    private var cacheDirectory: String? = null
    private val dataSources = mutableMapOf<Key, DataSource<LogListResult>>()

    /**
     * Sets the directory the log list is cached in, instead of the CT library's own directory. Use
     * this if that directory holds a log list that can't be replaced, for example one dated in the
     * future that another user of the library saved there. The new directory starts empty, so the
     * first request downloads the log list.
     *
     * Call it once at app start, before any interceptor or hostname verifier is created. It applies
     * to the whole process, so every SDK that uses this factory shares the one directory and the
     * one log list. Without a call, the CT library's own directory is used.
     *
     * [relativePath] is relative to the app's cache directory (`Context.getCacheDir`). It is trimmed
     * and lower cased, and a trailing `/` is removed, before it is compared and used, so
     * `"CT-List"` and `" ct-list/"` are the same directory. Use one directory per log list URL,
     * because different URLs in one directory overwrite each other's list.
     *
     * Calling it again with the same directory has no effect.
     *
     * @param relativePath directory under the app's cache directory, such as `"sudoplatform-ct"`.
     * @throws IllegalArgumentException if [relativePath] is blank, absolute, or has an empty, `.` or
     *  `..` segment.
     * @throws IllegalStateException if a different directory was already set, or if an interceptor
     *  or verifier has already been created without one.
     */
    @JvmStatic
    @Synchronized
    fun setCacheDirectory(relativePath: String) {
        val normalised = normaliseCacheDirectory(relativePath)
        if (cacheDirectory == normalised) return
        check(cacheDirectory == null) {
            "CT log list cache directory is already set to '$cacheDirectory', can't change it to '$normalised'"
        }
        check(dataSources.isEmpty()) {
            "CT log list cache directory can't be set to '$normalised' after the log list was already set up with the default directory"
        }
        cacheDirectory = normalised
    }

    /**
     * Trims, lower cases and validates a cache directory path. See [setCacheDirectory].
     */
    internal fun normaliseCacheDirectory(relativePath: String): String {
        val trimmed = relativePath.trim()
        require(trimmed.isNotEmpty()) { "CT log list cache directory must not be blank" }
        require(!trimmed.startsWith("/") && !trimmed.contains('\\')) {
            "CT log list cache directory must be relative to the app's cache directory: '$relativePath'"
        }
        val normalised = trimmed.trimEnd('/').lowercase(Locale.ROOT)
        require(normalised.split('/').none { it.isEmpty() || it == "." || it == ".." }) {
            "CT log list cache directory must not have empty, '.' or '..' segments: '$relativePath'"
        }
        return normalised
    }

    /**
     * The disk cache for the log list: the directory from [setCacheDirectory], or the CT library's
     * own directory if there isn't one.
     */
    @Synchronized
    internal fun diskCache(
        context: Context,
        logger: Logger? = null,
    ): DiskCache =
        cacheDirectory?.let { relativePath ->
            FileDiskCache(File(context.cacheDir, relativePath)) { logger?.warning(it) }
        } ?: AndroidDiskCache(context)

    /**
     * Creates a CT checking network interceptor.
     *
     * @param context any context; its application context is used.
     * @param ctLogListServiceConfig the [CONFIG_NAMESPACE] config section, or null if there isn't one.
     * @param logger optional logger. The first logger passed for a given config is used for the
     *  shared interceptor.
     * @return the interceptor, or null on Android 16 (API 36) and later.
     * @throws IllegalArgumentException if [ctLogListServiceConfig] has neither
     *  [CONFIG_EFFECTIVE_DATE_LOG_LIST_URL] nor [CONFIG_LOG_LIST_URL], or if
     *  [CONFIG_LOG_LIST_EFFECTIVE_DATE] is not a valid ISO-8601 instant.
     */
    @JvmStatic
    @JvmOverloads
    fun create(
        context: Context,
        ctLogListServiceConfig: JSONObject?,
        logger: Logger? = null,
    ): Interceptor? = create(context, ctLogListServiceConfig, logger, Build.VERSION.SDK_INT)

    internal fun create(
        context: Context,
        ctLogListServiceConfig: JSONObject?,
        logger: Logger?,
        sdkInt: Int,
    ): Interceptor? {
        val key = key(ctLogListServiceConfig, logger, sdkInt) ?: return null
        return interceptor(context.applicationContext ?: context, key.url, key.effectiveDate, logger)
    }

    /**
     * Creates a CT checking hostname verifier for clients that use `HttpsURLConnection` rather than
     * OkHttp. It follows the same rules as [create]: the same log list URL and effective date
     * choice, the same refusal rule, and null on Android 16 (API 36) and later.
     *
     * The verifier shares its log list data source with the interceptor from [create] for the same
     * URL and effective date, so both use one log list and one daily download. Every host is
     * checked.
     *
     * @param context any context; its application context is used.
     * @param ctLogListServiceConfig the [CONFIG_NAMESPACE] config section, or null if there isn't one.
     * @param delegate the verifier that checks the certificate matches the host. It runs first, and
     *  the connection is refused if it refuses. Do not pass a verifier that was returned by this
     *  method, or the default verifier after installing one as the default, because that would
     *  delegate to itself.
     * @param logger optional logger. Used for the verifier's warnings, and for the shared log list
     *  data source if this is the first call for the config.
     * @return the verifier, or null on Android 16 (API 36) and later. Create it once and reuse it:
     *  each verifier sets up its own trust manager on first use.
     * @throws IllegalArgumentException if [ctLogListServiceConfig] has neither
     *  [CONFIG_EFFECTIVE_DATE_LOG_LIST_URL] nor [CONFIG_LOG_LIST_URL], or if
     *  [CONFIG_LOG_LIST_EFFECTIVE_DATE] is not a valid ISO-8601 instant.
     */
    @JvmStatic
    @JvmOverloads
    fun createHostnameVerifier(
        context: Context,
        ctLogListServiceConfig: JSONObject?,
        delegate: HostnameVerifier,
        logger: Logger? = null,
    ): HostnameVerifier? = createHostnameVerifier(context, ctLogListServiceConfig, delegate, logger, Build.VERSION.SDK_INT)

    internal fun createHostnameVerifier(
        context: Context,
        ctLogListServiceConfig: JSONObject?,
        delegate: HostnameVerifier,
        logger: Logger?,
        sdkInt: Int,
    ): HostnameVerifier? {
        val key = key(ctLogListServiceConfig, logger, sdkInt) ?: return null

        val dataSource = dataSource(context.applicationContext ?: context, key, logger)
        return certificateTransparencyHostnameVerifier(delegate) {
            setLogListDataSource(dataSource)
            setFailOnError(failOnError(logger))
        }
    }

    /**
     * Chooses the data source key from the config, or returns null if CT checking is not applied on
     * [sdkInt].
     */
    private fun key(
        ctLogListServiceConfig: JSONObject?,
        logger: Logger?,
        sdkInt: Int,
    ): Key? {
        if (!CertificateTransparency.isCheckingEnabled(sdkInt)) {
            logger?.info("CT log list checking not applied on API level $sdkInt")
            return null
        }

        val url = logListUrl(ctLogListServiceConfig)
        val effectiveDate =
            CertificateTransparency.parseEffectiveDate(
                ctLogListServiceConfig?.optString(CONFIG_LOG_LIST_EFFECTIVE_DATE),
            )
        logger?.info("Using CT log list URL: $url, effective date: ${effectiveDate ?: "none"}")
        return Key(url, effectiveDate)
    }

    /**
     * Chooses the log list URL: [CONFIG_EFFECTIVE_DATE_LOG_LIST_URL], then [CONFIG_LOG_LIST_URL].
     * Blank values count as absent. With no section, [DEFAULT_LOG_LIST_URL] is used.
     *
     * @throws IllegalArgumentException if the section is present with neither key.
     */
    internal fun logListUrl(ctLogListServiceConfig: JSONObject?): String =
        if (ctLogListServiceConfig == null) {
            DEFAULT_LOG_LIST_URL
        } else {
            listOf(CONFIG_EFFECTIVE_DATE_LOG_LIST_URL, CONFIG_LOG_LIST_URL)
                .map { ctLogListServiceConfig.optString(it) }
                .firstOrNull { it.isNotBlank() }
                ?: throw IllegalArgumentException(
                    "$CONFIG_NAMESPACE config has neither $CONFIG_EFFECTIVE_DATE_LOG_LIST_URL nor $CONFIG_LOG_LIST_URL",
                )
        }

    @Synchronized
    internal fun interceptor(
        context: Context,
        url: String,
        effectiveDate: Instant?,
        logger: Logger?,
    ): Interceptor =
        Key(url, effectiveDate).let { key ->
            interceptors.getOrPut(key) {
                val dataSource = dataSource(context, key, logger)
                certificateTransparencyInterceptor {
                    setLogListDataSource(dataSource)
                    setFailOnError(failOnError(logger))
                }
            }
        }

    @Synchronized
    private fun dataSource(
        context: Context,
        key: Key,
        logger: Logger?,
    ): DataSource<LogListResult> =
        dataSources.getOrPut(key) {
            val clock =
                LogListClock(
                    store = SharedPreferencesLogListClockStore(context),
                    floor = key.effectiveDate,
                    log = { logger?.debug(it) },
                )
            LogListDataSourceFactory.createDataSource(
                logListService =
                    RefreshTrackingLogListService(
                        LogListDataSourceFactory.createLogListService(key.url),
                        clock,
                    ),
                diskCache = AnchoringDiskCache(diskCache(context, logger), clock),
                now = clock::now,
            )
        }

    /**
     * The refusal rule passed to the CT library. Logs a warning either way: when the connection is
     * refused because the certificate failed CT checking, and when checking is skipped because no
     * log list is usable.
     */
    internal fun failOnError(logger: Logger?): (VerificationResult.Failure) -> Boolean =
        { failure ->
            shouldFailOnError(failure).also { fail ->
                if (fail) {
                    logger?.warning("CT check failed, refusing connection: $failure")
                } else {
                    logger?.warning("CT checking skipped because no log list is usable: $failure")
                }
            }
        }

    /**
     * Decides whether a CT verification failure refuses the connection. Failures caused by the log
     * list (`VerificationResult.Failure.LogServersFailed`) don't; failures of the certificate itself
     * do.
     *
     * @param failure the verification failure.
     */
    internal fun shouldFailOnError(failure: VerificationResult.Failure): Boolean = failure !is VerificationResult.Failure.LogServersFailed

    /** For tests: the number of shared log list data sources. */
    @Synchronized
    internal fun dataSourceCount(): Int = dataSources.size

    /** For tests: forget the shared interceptors, data sources and cache directory setting. */
    @Synchronized
    internal fun reset() {
        interceptors.clear()
        dataSources.clear()
        cacheDirectory = null
    }
}
