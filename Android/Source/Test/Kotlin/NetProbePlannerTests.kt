package com.freedom.network

import org.junit.Assert.assertEquals
import org.junit.Test

/** The route planner on made-up network checks; the same cases as the Windows self-test. */
class NetProbePlannerTests {
    private val links = NetProbe.parseLinks(
        listOf(
            "vless://3f1e3a52-9c1d-4c55-8b3a-0d6f1b2c4e5f@203.0.113.10:443?encryption=none&flow=xtls-rprx-vision&security=reality&type=tcp&sni=www.example.com&fp=chrome&pbk=Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw&sid=6ba85179e30d4fc2#R",
            "vless://3f1e3a52-9c1d-4c55-8b3a-0d6f1b2c4e5f@example.org:443?encryption=none&security=tls&type=xhttp&sni=example.org&fp=chrome&alpn=h2&host=example.org&path=%2Fa1b2&mode=packet-up#X",
            "trojan://3f1e3a52-9c1d-4c55-8b3a-0d6f1b2c4e5f@example.org:443?security=tls&type=ws&sni=example.org&fp=chrome&alpn=http%2F1.1&host=example.org&path=%2Fws#T",
            "hysteria2://3f1e3a52-9c1d-4c55-8b3a-0d6f1b2c4e5f@example.org:443?sni=example.org#H",
            "vless://3f1e3a52-9c1d-4c55-8b3a-0d6f1b2c4e5f@example.org:443?encryption=mlkem768x25519plus.random.0rtt.Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw&security=tls&type=xhttp&sni=example.org&fp=chrome&alpn=h2%2Chttp%2F1.1&host=example.org&path=%2Fe1&mode=packet-up#KX",
            "vless://3f1e3a52-9c1d-4c55-8b3a-0d6f1b2c4e5f@example.org:8443?encryption=mlkem768x25519plus.random.0rtt.Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw&security=tls&type=ws&sni=example.org&fp=chrome&alpn=http%2F1.1&host=example.org&path=%2Fe2#KW",
        ),
    )
    private val mitm = NetProbe.TlsView(true, true, listOf("a".repeat(64)), "Okul", "test")
    private val clean = NetProbe.TlsView(true, false, emptyList(), "Let's Encrypt", "test")

    private fun result(tls: NetProbe.TlsView, udp: Boolean?, reality: Boolean?, vararg closed: Int) = NetProbe.Result().apply {
        this.tls = tls
        udpOk = udp
        realityOk = reality
        links.filter { it.security != "quic" }.map { it.host to it.port }.distinct()
            .forEach { (h, p) -> ports.add(NetProbe.PortResult(h, p, p !in closed, 40, "")) }
    }

    private fun kept(r: NetProbe.Result) = NetProbe.plan(links, r).filter { it.kept }.joinToString(",") { it.link.name }

    @Test
    fun parsesEveryLink() {
        assertEquals(listOf("R", "X", "T", "H", "KX", "KW"), links.map { it.name })
        assertEquals(listOf(false, false, false, false, true, true), links.map { it.shielded })
        assertEquals("quic", links[3].security)
    }

    @Test
    fun inspectingNetworkKeepsOnlyShieldedRoutes() {
        assertEquals("KX,KW", kept(result(mitm, false, false)))
        assertEquals("KX", kept(result(mitm, false, null, 8443)))
    }

    @Test
    fun cleanNetworkPrefersReality() {
        assertEquals("R", kept(result(clean, true, true)).split(',')[0])
    }

    @Test
    fun blockedRealityAndUdpAreLeftOut() {
        assertEquals("X,KX,T,KW", kept(result(clean, false, false)))
    }

    @Test
    fun nothingReachableTriesAll() {
        assertEquals(6, kept(result(clean, false, null, 443, 8443)).split(',').size)
    }
}
