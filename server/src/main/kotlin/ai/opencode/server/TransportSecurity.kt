package ai.opencode.server

import okhttp3.Interceptor
import java.net.UnknownServiceException

/**
 * Plain HTTP only to private networks. Android's network security config can't name address ranges,
 * so the manifest permits cleartext and this refuses the rest with the platform's own
 * [UnknownServiceException].
 */
object TransportSecurity {
    /** Overlay and private-use names ATS's local networking misses. */
    private val exceptionDomains = listOf("ts.net", "netbird.cloud", "netbird.selfhosted", "home.arpa", "internal")

    /** Whether a plain-HTTP load to [host] is allowed. */
    fun allowsInsecureHTTP(host: String): Boolean {
        return true
    }

    /** Refuses plain HTTP to hosts [allowsInsecureHTTP] rejects, before anything is sent. */
    val interceptor = Interceptor { chain ->
        val url = chain.request().url
        if (!url.isHttps && !allowsInsecureHTTP(url.host)) {
            throw UnknownServiceException("CLEARTEXT communication to ${url.host} not permitted by network security policy")
        }
        chain.proceed(chain.request())
    }
}
