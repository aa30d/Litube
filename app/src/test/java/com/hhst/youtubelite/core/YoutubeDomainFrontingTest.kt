package com.hhst.youtubelite.core

import java.net.InetAddress
import java.net.Socket
import javax.net.ssl.HandshakeCompletedListener
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import okhttp3.Dns
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class YoutubeDomainFrontingTest {
    @Test
    fun onlyYoutubeAndGooglevideoHostsUseTheFrontingSni() {
        assertEquals(YoutubeDomainFronting.FRONT_SNI_HOST, YoutubeDomainFronting.sniFor("www.youtube.com"))
        assertEquals(YoutubeDomainFronting.FRONT_SNI_HOST, YoutubeDomainFronting.sniFor("youtube.com"))
        assertEquals(YoutubeDomainFronting.FRONT_SNI_HOST, YoutubeDomainFronting.sniFor("m.youtube.com"))
        assertEquals(YoutubeDomainFronting.FRONT_SNI_HOST, YoutubeDomainFronting.sniFor("www.googlevideo.com"))
        assertEquals(YoutubeDomainFronting.FRONT_SNI_HOST, YoutubeDomainFronting.sniFor("r2---sn-a5mekn.googlevideo.com"))
        assertEquals(YoutubeDomainFronting.FRONT_SNI_HOST, YoutubeDomainFronting.sniFor("GOOGLEVIDEO.COM."))

        assertNull(YoutubeDomainFronting.sniFor("googlevideo.com.attacker.invalid"))
        assertNull(YoutubeDomainFronting.sniFor("example.com"))
    }

    @Test
    fun dnsResolvesFrontHostForYoutubeAndGooglevideoButKeepsOtherLookups() {
        val lookups = mutableListOf<String>()
        val addresses = listOf(InetAddress.getByName("203.0.113.7"))
        val dns = YoutubeDomainFronting.frontingDns(Dns { host -> lookups += host; addresses })

        assertEquals(addresses, dns.lookup("www.youtube.com"))
        assertEquals(addresses, dns.lookup("youtube.com"))
        assertEquals(addresses, dns.lookup("r2---sn-a5mekn.googlevideo.com"))
        assertEquals(addresses, dns.lookup("api.example.com"))
        assertEquals(
            listOf("www.google.com", "www.google.com", "www.google.com", "api.example.com"),
            lookups,
        )
    }

    @Test
    fun socketFactoryChangesOnlyTheServerNameAndKeepsTheRequestedHost() {
        val delegate = RecordingSocketFactory()
        val factory = YoutubeDomainFronting.socketFactory(delegate)
        val result = factory.createSocket(Socket(), "www.youtube.com", 443, true) as SSLSocket

        assertEquals("www.youtube.com", delegate.requestedHost)
        assertEquals(
            YoutubeDomainFronting.FRONT_SNI_HOST,
            (delegate.createdSocket.sslParameters.serverNames.single() as SNIHostName).asciiName,
        )
        // OkHttp/JDK platforms may set server names after the factory returns; keep the override.
        result.sslParameters = result.sslParameters.apply { serverNames = listOf(SNIHostName("www.youtube.com")) }
        assertEquals(
            YoutubeDomainFronting.FRONT_SNI_HOST,
            (delegate.createdSocket.sslParameters.serverNames.single() as SNIHostName).asciiName,
        )
        assertTrue(result !== delegate.createdSocket)
    }

    @Test
    fun unrelatedSocketIsReturnedUnchanged() {
        val delegate = RecordingSocketFactory()
        val factory = YoutubeDomainFronting.socketFactory(delegate)
        val result = factory.createSocket(Socket(), "api.example.com", 443, true)

        assertEquals("api.example.com", delegate.requestedHost)
        assertSame(delegate.createdSocket, result)
        assertTrue(delegate.createdSocket.sslParameters.serverNames.isNullOrEmpty())
    }

    @Test
    fun certificateHostnameVerificationUsesFrontHostOnlyForFrontedRequests() {
        val hosts = mutableListOf<String>()
        val verifier = YoutubeDomainFronting.frontingHostnameVerifier(HostnameVerifier { host, _ ->
            hosts += host
            host == YoutubeDomainFronting.FRONT_SNI_HOST || host == "api.example.com"
        })

        assertTrue(verifier.verify("www.youtube.com", null))
        assertTrue(verifier.verify("api.example.com", null))
        assertTrue(verifier.verify("r3---sn.googlevideo.com", null))
        assertEquals(
            listOf("www.google.com", "api.example.com", "www.google.com"),
            hosts,
        )
        assertFalse(YoutubeDomainFronting.frontingHostnameVerifier(HostnameVerifier { _, _ -> false })
            .verify("www.youtube.com", null))
    }

    private class RecordingSocketFactory : SSLSocketFactory() {
        var requestedHost: String? = null
        lateinit var createdSocket: RecordingSslSocket

        override fun getDefaultCipherSuites(): Array<String> = emptyArray()
        override fun getSupportedCipherSuites(): Array<String> = emptyArray()

        override fun createSocket(socket: Socket, host: String, port: Int, autoClose: Boolean): Socket =
            record(host)

        override fun createSocket(host: String, port: Int): Socket = record(host)
        override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket = record(host)
        override fun createSocket(host: InetAddress, port: Int): Socket = record(host.hostName)
        override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket =
            record(address.hostName)
        override fun createSocket(): Socket = record("")

        private fun record(host: String): RecordingSslSocket {
            requestedHost = host
            return RecordingSslSocket().also { createdSocket = it }
        }
    }

    private class RecordingSslSocket : SSLSocket() {
        private var parameters = SSLParameters()

        override fun getSupportedCipherSuites(): Array<String> = emptyArray()
        override fun getEnabledCipherSuites(): Array<String> = emptyArray()
        override fun setEnabledCipherSuites(suites: Array<out String>) = Unit
        override fun getSupportedProtocols(): Array<String> = emptyArray()
        override fun getEnabledProtocols(): Array<String> = emptyArray()
        override fun setEnabledProtocols(protocols: Array<out String>) = Unit
        override fun getSession(): SSLSession = throw UnsupportedOperationException("unused by test")
        override fun addHandshakeCompletedListener(listener: HandshakeCompletedListener) = Unit
        override fun removeHandshakeCompletedListener(listener: HandshakeCompletedListener) = Unit
        override fun startHandshake() = Unit
        override fun setUseClientMode(mode: Boolean) = Unit
        override fun getUseClientMode(): Boolean = true
        override fun setNeedClientAuth(need: Boolean) = Unit
        override fun getNeedClientAuth(): Boolean = false
        override fun setWantClientAuth(want: Boolean) = Unit
        override fun getWantClientAuth(): Boolean = false
        override fun setEnableSessionCreation(flag: Boolean) = Unit
        override fun getEnableSessionCreation(): Boolean = true
        override fun getSSLParameters(): SSLParameters = parameters
        override fun setSSLParameters(params: SSLParameters) { parameters = params }
    }
}
