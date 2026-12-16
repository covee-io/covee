import Foundation
import Network
import Security

/// A new 128-bit secret for each invitation. Never stored in the password keychain.
enum DesktopPairing {
    static let port: UInt16 = 5901

    static func makeCode() -> String {
        var random = SystemRandomNumberGenerator()
        return (0..<16).map { _ in String(format: "%02x", UInt8.random(in: .min ... .max, using: &random)) }.joined()
    }

    static func normalized(_ code: String) -> String? {
        let value = code.lowercased().filter { !$0.isWhitespace && $0 != "-" }
        guard value.utf8.count == 32, value.allSatisfy({ $0.isHexDigit && $0.isASCII }) else { return nil }
        return value
    }

    static func tls(_ code: String) -> NWProtocolTLS.Options {
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        let secret = Array(code.utf8).withUnsafeBytes { DispatchData(bytes: $0) }
        let identity = Array("Covee Desktop".utf8).withUnsafeBytes { DispatchData(bytes: $0) }
        sec_protocol_options_add_pre_shared_key(options, secret as __DispatchData, identity as __DispatchData)
        sec_protocol_options_add_tls_ciphersuite(options, TLS_PSK_WITH_AES_128_GCM_SHA256)
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv12)
        sec_protocol_options_set_max_tls_protocol_version(options, .TLSv12)
        return tls
    }
}
