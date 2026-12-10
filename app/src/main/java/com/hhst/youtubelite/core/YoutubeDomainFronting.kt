package com.hhst.youtubelite.core

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.net.SocketAddress
import java.nio.channels.SocketChannel
import java.security.KeyStore
import java.util.Locale
import javax.net.ssl.HandshakeCompletedListener
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import okhttp3.Dns
import okhttp3.OkHttpClient

/**
 * Sends TLS SNI and resolves DNS using `www.google.com` for YouTube web and Googlevideo hosts,
 * while keeping the request URL and HTTP authority at the original host. App-owned OkHttp
 * clients use it directly; eligible WebView GET/HEAD requests are bridged through OkHttp.
 */
internal object YoutubeDomainFronting {
    const val FRONT_SNI_HOST = "www.google.com"
    private val YOUTUBE_HOSTS = setOf("youtube.com", "www.youtube.com", "m.youtube.com")

    private data class DefaultTls(val socketFactory: SSLSocketFactory, val trustManager: X509TrustManager)

    private val defaultTls: DefaultTls by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        val managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(null as KeyStore?)
        }.trustManagers
        val trustManager = managers.filterIsInstance<X509TrustManager>().singleOrNull()
            ?: error("Expected one default X509 trust manager")
        val context = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(trustManager), null)
        }
        DefaultTls(context.socketFactory, trustManager)
    }

    /** Install SNI rewriting and corresponding front-host certificate verification on a client. */
    fun install(builder: OkHttpClient.Builder, delegateDns: Dns = Dns.SYSTEM): OkHttpClient.Builder {
        val tls = defaultTls
        return builder
            .dns(frontingDns(delegateDns))
            .sslSocketFactory(FrontingSocketFactory(tls.socketFactory), tls.trustManager)
            .hostnameVerifier(frontingHostnameVerifier(HttpsURLConnection.getDefaultHostnameVerifier()))
    }

    internal fun frontingDns(delegate: Dns): Dns = Dns { host ->
        delegate.lookup(sniFor(host) ?: host)
    }

    /** Exact YouTube web host plus all rotating Googlevideo CDN hostnames. */
    internal fun sniFor(host: String?): String? {
        val normalized = host?.removeSuffix(".")?.lowercase(Locale.ROOT) ?: return null
        val isGooglevideo = normalized == "googlevideo.com" || normalized.endsWith(".googlevideo.com")
        val isYoutube = normalized in YOUTUBE_HOSTS
        return if (isYoutube || isGooglevideo) FRONT_SNI_HOST else null
    }

    internal fun frontingHostnameVerifier(delegate: HostnameVerifier): HostnameVerifier =
        HostnameVerifier { host, session ->
            delegate.verify(sniFor(host) ?: host, session)
        }

    internal fun socketFactory(delegate: SSLSocketFactory): SSLSocketFactory = FrontingSocketFactory(delegate)

    private class FrontingSocketFactory(private val delegate: SSLSocketFactory) : SSLSocketFactory() {
        override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
        override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

        override fun createSocket(socket: Socket, host: String, port: Int, autoClose: Boolean): Socket {
            val frontHost = sniFor(host) ?: return delegate.createSocket(socket, host, port, autoClose)
            val ssl = delegate.createSocket(socket, host, port, autoClose) as? SSLSocket
                ?: throw IOException("TLS socket factory returned a non-SSL socket")
            return FrontingSocket(ssl, frontHost)
        }

        override fun createSocket(host: String, port: Int): Socket =
            createSocketForHost(host) { delegate.createSocket(host, port) }

        override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
            createSocketForHost(host) { delegate.createSocket(host, port, localHost, localPort) }

        override fun createSocket(host: InetAddress, port: Int): Socket = delegate.createSocket(host, port)

        override fun createSocket(
            address: InetAddress,
            port: Int,
            localAddress: InetAddress,
            localPort: Int,
        ): Socket = delegate.createSocket(address, port, localAddress, localPort)

        override fun createSocket(): Socket = delegate.createSocket()

        private inline fun createSocketForHost(host: String, create: () -> Socket): Socket {
            val frontHost = sniFor(host) ?: return create()
            val ssl = create() as? SSLSocket
                ?: throw IOException("TLS socket factory returned a non-SSL socket")
            return FrontingSocket(ssl, frontHost)
        }
    }

    /**
     * OkHttp's Android platform deliberately skips TLS extensions for custom SSLSocket classes.
     * Set SNI before returning this wrapper; on platforms which configure SSLParameters later,
     * rewrite the server-name list there too. Android will use HTTP/1.1 for these custom sockets
     * because OkHttp cannot negotiate ALPN on its own socket adapters through a wrapper.
     */
    private class FrontingSocket(
        private val delegate: SSLSocket,
        private val frontHost: String,
    ) : SSLSocket() {
        init {
            delegate.sslParameters = forceFrontSni(delegate.sslParameters)
        }

        private fun forceFrontSni(parameters: SSLParameters): SSLParameters = parameters.apply {
            serverNames = listOf(SNIHostName(frontHost))
        }

        override fun getSSLParameters(): SSLParameters = delegate.sslParameters

        override fun setSSLParameters(params: SSLParameters) {
            delegate.sslParameters = forceFrontSni(params)
        }

        override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites
        override fun getEnabledCipherSuites(): Array<String> = delegate.enabledCipherSuites
        override fun setEnabledCipherSuites(suites: Array<out String>) { delegate.enabledCipherSuites = suites }
        override fun getSupportedProtocols(): Array<String> = delegate.supportedProtocols
        override fun getEnabledProtocols(): Array<String> = delegate.enabledProtocols
        override fun setEnabledProtocols(protocols: Array<out String>) { delegate.enabledProtocols = protocols }
        override fun getSession(): SSLSession = delegate.session
        override fun getHandshakeSession(): SSLSession? = delegate.handshakeSession
        override fun addHandshakeCompletedListener(listener: HandshakeCompletedListener) {
            delegate.addHandshakeCompletedListener(listener)
        }
        override fun removeHandshakeCompletedListener(listener: HandshakeCompletedListener) {
            delegate.removeHandshakeCompletedListener(listener)
        }
        override fun startHandshake() { delegate.startHandshake() }
        override fun setUseClientMode(mode: Boolean) { delegate.useClientMode = mode }
        override fun getUseClientMode(): Boolean = delegate.useClientMode
        override fun setNeedClientAuth(need: Boolean) { delegate.needClientAuth = need }
        override fun getNeedClientAuth(): Boolean = delegate.needClientAuth
        override fun setWantClientAuth(want: Boolean) { delegate.wantClientAuth = want }
        override fun getWantClientAuth(): Boolean = delegate.wantClientAuth
        override fun setEnableSessionCreation(flag: Boolean) { delegate.enableSessionCreation = flag }
        override fun getEnableSessionCreation(): Boolean = delegate.enableSessionCreation

        // These methods exist on API 29+ / Java 9+. Reflection keeps the wrapper safe on API 24–28.
        override fun getApplicationProtocol(): String = invokeString("getApplicationProtocol")
        override fun getHandshakeApplicationProtocol(): String = invokeString("getHandshakeApplicationProtocol")

        private fun invokeString(name: String): String = runCatching {
            delegate.javaClass.getMethod(name).invoke(delegate) as? String
        }.getOrNull().orEmpty()

        override fun bind(bindpoint: SocketAddress?) { delegate.bind(bindpoint) }
        override fun connect(endpoint: SocketAddress?) { delegate.connect(endpoint) }
        override fun connect(endpoint: SocketAddress?, timeout: Int) { delegate.connect(endpoint, timeout) }
        override fun getChannel(): SocketChannel? = delegate.channel
        override fun getInetAddress(): InetAddress? = delegate.inetAddress
        override fun getLocalAddress(): InetAddress? = delegate.localAddress
        override fun getLocalPort(): Int = delegate.localPort
        override fun getLocalSocketAddress(): SocketAddress? = delegate.localSocketAddress
        override fun getPort(): Int = delegate.port
        override fun getRemoteSocketAddress(): SocketAddress? = delegate.remoteSocketAddress
        override fun getInputStream(): InputStream = delegate.inputStream
        override fun getOutputStream(): OutputStream = delegate.outputStream
        override fun setTcpNoDelay(on: Boolean) { delegate.tcpNoDelay = on }
        override fun getTcpNoDelay(): Boolean = delegate.tcpNoDelay
        override fun setSoLinger(on: Boolean, linger: Int) { delegate.setSoLinger(on, linger) }
        override fun getSoLinger(): Int = delegate.soLinger
        override fun sendUrgentData(data: Int) { delegate.sendUrgentData(data) }
        override fun setOOBInline(on: Boolean) { delegate.setOOBInline(on) }
        override fun getOOBInline(): Boolean = delegate.getOOBInline()
        override fun setSoTimeout(timeout: Int) { delegate.soTimeout = timeout }
        override fun getSoTimeout(): Int = delegate.soTimeout
        override fun setSendBufferSize(size: Int) { delegate.sendBufferSize = size }
        override fun getSendBufferSize(): Int = delegate.sendBufferSize
        override fun setReceiveBufferSize(size: Int) { delegate.receiveBufferSize = size }
        override fun getReceiveBufferSize(): Int = delegate.receiveBufferSize
        override fun setKeepAlive(on: Boolean) { delegate.keepAlive = on }
        override fun getKeepAlive(): Boolean = delegate.keepAlive
        override fun setTrafficClass(tc: Int) { delegate.trafficClass = tc }
        override fun getTrafficClass(): Int = delegate.trafficClass
        override fun setReuseAddress(on: Boolean) { delegate.reuseAddress = on }
        override fun getReuseAddress(): Boolean = delegate.reuseAddress
        override fun close() { delegate.close() }
        override fun shutdownInput() { delegate.shutdownInput() }
        override fun shutdownOutput() { delegate.shutdownOutput() }
        override fun isConnected(): Boolean = delegate.isConnected
        override fun isBound(): Boolean = delegate.isBound
        override fun isClosed(): Boolean = delegate.isClosed
        override fun isInputShutdown(): Boolean = delegate.isInputShutdown
        override fun isOutputShutdown(): Boolean = delegate.isOutputShutdown
        override fun setPerformancePreferences(connectionTime: Int, latency: Int, bandwidth: Int) {
            delegate.setPerformancePreferences(connectionTime, latency, bandwidth)
        }
        override fun toString(): String = delegate.toString()
    }
}
