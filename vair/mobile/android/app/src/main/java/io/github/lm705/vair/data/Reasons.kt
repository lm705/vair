package io.github.lm705.vair.data

import android.content.Context
import io.github.lm705.vair.R

/** The library says what is wrong in English. What it says often is said in the user's language. */
object Reasons {
    /** The app's own word to the library, which says it back. */
    const val NOT_ALLOWED = "Android did not allow the VPN connection"

    private val known = mapOf(
        "no answer" to R.string.why_no_answer,
        "context deadline exceeded" to R.string.why_no_answer,
        "no server is chosen" to R.string.why_nothing_chosen,
        "none of the servers answers" to R.string.why_none_answers,
        "there is no other server to switch to" to R.string.why_no_other,
        "none of the other servers answers" to R.string.why_no_other_answers,
        "not connected: a subscription is loaded through the server" to R.string.why_not_connected,
        "an address without encryption (http) is loaded only through the server" to R.string.why_plain_address,
        "the server redirects to an address without encryption (http)" to R.string.why_plain_redirect,
        "there is no such name" to R.string.why_no_name,
        "no servers found" to R.string.why_no_servers,
        "this address is in the list already" to R.string.why_source_there,
        "the address of a source begins with https://" to R.string.why_no_source,
        "not a site or an address" to R.string.why_not_a_site,
        "not a regular expression" to R.string.why_not_a_regexp,
        "a category does not work on a phone" to R.string.why_category,
        "not the address of a DNS server" to R.string.why_not_dns,
        "not an IP address, nor an https address with one" to R.string.why_not_direct_dns,
        "the answer had no address in it" to R.string.why_no_exit,
        "not connected" to R.string.why_no_connection,
        "this server is not in the list any more" to R.string.why_gone,
        "this server is in the list already" to R.string.why_there,
        "this configuration cannot be edited" to R.string.why_not_editable,
        "address is required" to R.string.why_address,
        "port must be 1–65535" to R.string.why_port_number,
        "UUID is required" to R.string.why_uuid,
        "password is required" to R.string.why_password,
        "method is required" to R.string.why_method,
        "the private key is required" to R.string.why_private_key,
        "the peer's public key is required" to R.string.why_peer_key,
        "the address should be a host name or an IP, without a scheme or a path" to R.string.why_whole_address,
        "the address has a character that cannot be in a host name" to R.string.why_address_letter,
        "certificate SHA-256: expected 64 hexadecimal characters" to R.string.why_pin,
        "ECH: expected an ECH configuration in base64" to R.string.why_ech,
        "paste an xray or sing-box outbound, or a whole configuration" to R.string.why_no_json,
        "this is not valid JSON" to R.string.why_not_json,
        "no outbound here goes to a server" to R.string.why_json_no_server,
        "the password is too short" to R.string.why_short,
        "this is not a file of Vair" to R.string.why_not_vair,
        "the file is of a newer Vair" to R.string.why_newer,
        "the password is another one, or the file is damaged" to R.string.why_not_opened,
        "Vair was closed meanwhile" to R.string.why_closed,
        "the file was not written whole" to R.string.why_not_whole,
        "the file could not be opened" to R.string.why_no_file,
        "a subscription has one source at the least" to R.string.why_last_source,
        "the network has no DNS server" to R.string.why_no_dns_server,
        "the phone has no network" to R.string.no_network,
        "Vair crashed more than once while it used this server" to R.string.why_stops_vair,
        "xray does not carry this server" to R.string.why_no_engine,
        "sing-box does not carry this server" to R.string.why_no_engine,
        "no engine carries this server" to R.string.why_no_engine,
        "the HTTP disguise is too long for xray" to R.string.why_disguise,
        "sendThrough is not an IP address" to R.string.why_send_through,
        "downloadSettings has no server address" to R.string.why_download,
        "downloadSettings has another network than xhttp" to R.string.why_download_network,
        "the configuration connects through another outbound" to R.string.why_through_another,
        "finalmask has a negative number" to R.string.why_mask,
        "the xdrive transport goes to a folder or a storage service, not to the server" to R.string.why_xdrive,
        "masterKeyLog is not allowed: it writes the keys of the connection to a file" to R.string.why_key_log,
        "xray no longer allows turning off the certificate check (allowInsecure) — pin the certificate instead: pinnedPeerCertSha256 in the configuration" to
            R.string.why_insecure,
        "xray no longer connects to a public address without TLS, and sing-box does not run this transport" to R.string.why_plaintext,
        "xray no longer has the HTTP/2 and QUIC transports, and sing-box cannot run this configuration" to R.string.why_transport,
        "legacy XTLS (security=xtls) is no longer supported by xray or sing-box" to R.string.why_xtls,
        "neither xray nor sing-box supports this Shadowsocks cipher" to R.string.why_cipher,
        "sing-box runs Hysteria v1 over UDP only, not faketcp or wechat-video" to R.string.why_hysteria,
    )

    private val name = Regex("(.+) was not found: (.+)")
    private val port = Regex("the port (\\d+) could not be opened")
    private val dns = Regex("(.+) does not answer")
    private val halfAddress = Regex("the address has an empty part: \"(.*)\"|\"(.*)\" looks like an incomplete IP address")
    private val status = Regex("HTTP (\\d+)")
    private val unreadable = Regex("(xray|sing-box): the engine cannot read the configuration: .*", RegexOption.DOT_MATCHES_ALL)
    private val foreignFile = Regex("(.+) is not allowed to name a file on another computer")
    private val notJson = Regex("(.+): expected a JSON object")

    fun text(context: Context, reason: String): String {
        known[reason]?.let { return context.getString(it) }
        name.matchEntire(reason)?.destructured?.let { (site, why) ->
            return context.getString(R.string.why_no_address, site, text(context, why))
        }
        port.matchEntire(reason)?.destructured?.let { (port) -> return context.getString(R.string.why_port, port) }
        dns.matchEntire(reason)?.destructured?.let { (server) ->
            return if (server == "the network's DNS") context.getString(R.string.why_no_network_dns) else context.getString(R.string.why_no_dns, server)
        }
        halfAddress.matchEntire(reason)?.let { return context.getString(R.string.why_half_address, it.groupValues[1] + it.groupValues[2]) }
        status.matchEntire(reason)?.destructured?.let { (code) -> return context.getString(R.string.why_status, code) }
        unreadable.matchEntire(reason)?.destructured?.let { (engine) -> return context.getString(R.string.why_unreadable, engine) }
        if (reason.endsWith(NOT_ALLOWED)) return context.getString(R.string.not_allowed)
        foreignFile.matchEntire(reason)?.destructured?.let { (what) -> return context.getString(R.string.why_foreign_file, what) }
        notJson.matchEntire(reason)?.destructured?.let { (what) -> return context.getString(R.string.why_not_object, what) }
        return reason
    }
}
