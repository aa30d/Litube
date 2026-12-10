package com.hhst.youtubelite.core

import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import java.io.ByteArrayInputStream
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.util.Locale
import java.util.concurrent.TimeUnit
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaTypeOrNull

/**
 * Routes supported WebView requests for the fronted hosts through the same OkHttp TLS and DNS
 * policy. WebResourceRequest does not expose a POST body, so unsupported methods are blocked
 * rather than silently falling back to a direct WebView connection.
 */
internal object WebViewDomainFronting {
    private val client by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        YoutubeDomainFronting.install(OkHttpClient.Builder())
            .followRedirects(false)
            .followSslRedirects(false)
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(45, TimeUnit.SECONDS)
            .build()
    }

    private val requestHopByHop = setOf(
        "host", "cookie", "content-length", "accept-encoding", "connection", "keep-alive",
        "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
    )
    private val responseHopByHop = setOf(
        "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
        "trailer", "transfer-encoding", "upgrade",
    )

    fun intercept(
        request: WebResourceRequest,
        cookies: CookieManager,
        userAgent: String,
    ): WebResourceResponse? {
        val requestUrl = request.url
        if (!requestUrl.scheme.equals("https", ignoreCase = true) ||
            YoutubeDomainFronting.sniFor(requestUrl.host) == null) return null
        val url = requestUrl.toString().toHttpUrlOrNull() ?: return errorResponse(502, "Bad Gateway")
        if (url.username.isNotEmpty() || url.password.isNotEmpty()) return errorResponse(400, "Bad Request")

        val method = request.method.uppercase(Locale.ROOT)
        if (method !in setOf("GET", "HEAD")) return errorResponse(501, "Not Implemented")

        val builder = Request.Builder().url(url)
        var hasUserAgent = false
        request.requestHeaders.forEach { (name, value) ->
            val normalized = name.lowercase(Locale.ROOT)
            if (normalized == "user-agent") hasUserAgent = true
            if (normalized !in requestHopByHop) builder.header(name, value)
        }
        if (!hasUserAgent && userAgent.isNotBlank()) builder.header("User-Agent", userAgent)

        val cookie = runCatching { cookies.getCookie(url.toString()) }.getOrNull()
            ?: request.requestHeaders.entries.firstOrNull { it.key.equals("Cookie", ignoreCase = true) }?.value
        if (!cookie.isNullOrBlank()) builder.header("Cookie", cookie)

        val response = try {
            client.newCall(builder.method(method, null).build()).execute()
        } catch (_: IOException) {
            return errorResponse(502, "Bad Gateway")
        } catch (_: IllegalArgumentException) {
            return errorResponse(502, "Bad Gateway")
        }

        response.headers.values("Set-Cookie").forEach { value ->
            runCatching { cookies.setCookie(url.toString(), value) }
        }
        return try {
            response.toWebResourceResponse()
        } catch (_: Exception) {
            response.close()
            errorResponse(502, "Bad Gateway")
        }
    }

    private fun Response.toWebResourceResponse(): WebResourceResponse {
        val mediaType = body?.contentType() ?: header("Content-Type")?.toMediaTypeOrNull()
        val mimeType = mediaType?.let { "${it.type}/${it.subtype}" } ?: "application/octet-stream"
        val encoding = mediaType?.charset(Charsets.UTF_8)?.name()
        val responseHeaders = linkedMapOf<String, String>()
        headers.names().forEach { name ->
            val normalized = name.lowercase(Locale.ROOT)
            if (normalized !in responseHopByHop && normalized != "set-cookie") {
                responseHeaders[name] = headers.values(name).joinToString(", ")
            }
        }
        val stream = responseStream()
        return WebResourceResponse(
            mimeType,
            encoding,
            code,
            message.takeIf { it.isNotBlank() } ?: fallbackReason(code),
            responseHeaders,
            stream,
        )
    }

    private fun Response.responseStream(): InputStream {
        val response = this
        val source = body?.byteStream()
        if (source == null) {
            close()
            return ByteArrayInputStream(ByteArray(0))
        }
        return object : FilterInputStream(source) {
            private var closed = false
            override fun close() {
                if (closed) return
                closed = true
                try {
                    super.close()
                } finally {
                    response.close()
                }
            }
        }
    }

    private fun errorResponse(code: Int, reason: String) = WebResourceResponse(
        "text/plain",
        "UTF-8",
        code,
        reason,
        emptyMap(),
        ByteArrayInputStream(ByteArray(0)),
    )

    private fun fallbackReason(code: Int): String = when (code) {
        200 -> "OK"
        206 -> "Partial Content"
        301 -> "Moved Permanently"
        302 -> "Found"
        303 -> "See Other"
        304 -> "Not Modified"
        307 -> "Temporary Redirect"
        308 -> "Permanent Redirect"
        400 -> "Bad Request"
        401 -> "Unauthorized"
        403 -> "Forbidden"
        404 -> "Not Found"
        500 -> "Internal Server Error"
        502 -> "Bad Gateway"
        503 -> "Service Unavailable"
        else -> "Response"
    }
}
