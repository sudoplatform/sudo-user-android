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
import com.appmattus.certificatetransparency.certificateTransparencyInterceptor
import com.appmattus.certificatetransparency.loglist.LogListDataSourceFactory
import com.sudoplatform.sudologging.Logger
import okhttp3.Interceptor
import org.json.JSONObject
import java.time.Instant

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
 * - Returns null on Android 16 (API 36) and later, where the SDK does not apply its own CT checking.
 * - The log list is downloaded at most once a day, during the first HTTPS request after a day has
 *   passed. That request waits for the download.
 * - A newer valid log list from the server replaces the cached one at the next daily download. If
 *   the served list is older, unreadable or unavailable, the cached list keeps being used, however
 *   old it is.
 * - Connections are never refused because of a log list problem. If the library has no usable log
 *   list (for example a new install whose download failed or was rejected), the connection is
 *   allowed without CT checking and a warning is logged. Connections are still refused when the
 *   certificate fails CT checking against a usable list.
 * - Calls with the same URL and effective date share one interceptor, and so one log list data
 *   source, per process.
 *
 * No declaration in this file names the CT library's sealed `LogListResult`, `RawLogListResult`
 * or `VerificationResult` types, because the Dokka bundled with the Android Gradle Plugin (used for
 * the published javadoc jar) cannot read them.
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

        return interceptor(context.applicationContext ?: context, url, effectiveDate, logger)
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
        interceptors.getOrPut(Key(url, effectiveDate)) {
            val clock =
                LogListClock(
                    store = SharedPreferencesLogListClockStore(context),
                    floor = effectiveDate,
                    log = { logger?.debug(it) },
                )
            val dataSource =
                LogListDataSourceFactory.createDataSource(
                    logListService =
                        RefreshTrackingLogListService(
                            LogListDataSourceFactory.createLogListService(url),
                            clock,
                        ),
                    diskCache = anchoringDiskCache(AndroidDiskCache(context), clock),
                    now = clock::now,
                )
            certificateTransparencyInterceptor {
                setLogListDataSource(dataSource)
                setFailOnError { failure ->
                    shouldFailOnError(failure).also { fail ->
                        if (!fail) logger?.warning("CT checking skipped because no log list is usable: $failure")
                    }
                }
            }
        }

    /**
     * Decides whether a CT verification failure refuses the connection. Failures caused by the log
     * list (`VerificationResult.Failure.LogServersFailed`) don't; failures of the certificate itself
     * do.
     *
     * @param failure a `VerificationResult.Failure`. Typed as [Any] so the signature doesn't name
     *  the library's sealed type; see the class KDoc.
     */
    internal fun shouldFailOnError(failure: Any): Boolean = failure !is VerificationResult.Failure.LogServersFailed

    /** For tests: forget the shared interceptors. */
    @Synchronized
    internal fun reset() {
        interceptors.clear()
    }
}
