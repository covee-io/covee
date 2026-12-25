#if os(macOS)
import Foundation
import OpenDirectory

/// Checks a Mac account's user name and password with the same directory the
/// login window uses — local accounts and network accounts alike. This is how
/// a phone pairs when nobody is at the Mac: knowing the account's password is
/// the authority, exactly as it is for screen sharing and SSH, and the mesh
/// already keeps strangers off the wire.
///
/// Blocking directory work runs off the main actor and the answer arrives on
/// it. Failures are counted here (ControlPolicy says how long they cost):
/// guessing slows down, a typo costs one beat.
@MainActor
final class MacAccountAuthenticator {
    static let shared = MacAccountAuthenticator()

    private var failures = 0
    private var lockedUntil: TimeInterval = 0

    /// Verifies the account. The reply runs on the main actor; the password
    /// is not kept after the check.
    func verify(user: String, password: String, reply: @escaping (Result<Void, Error>) -> Void) {
        let now = ProcessInfo.processInfo.systemUptime
        if now < lockedUntil {
            reply(.failure(AccountError.lockedOut(seconds: Int((lockedUntil - now).rounded(.up)))))
            return
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let result = Self.check(user: user, password: password)
            Task { @MainActor in
                guard case .failure(let error) = result else {
                    self.failures = 0
                    reply(.success(()))
                    return
                }
                self.failures += 1
                let punishment = ControlPolicy.signInPunishment(failures: self.failures)
                if punishment.lockout > 0 {
                    // From now, not from when this answer lands: the attempts
                    // after this one are what the lockout turns away.
                    self.lockedUntil = ProcessInfo.processInfo.systemUptime + punishment.lockout
                    self.failures = 0
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + punishment.answerDelay) {
                    MainActor.assumeIsolated { reply(.failure(error)) }
                }
            }
        }
    }

    nonisolated private static func check(user: String, password: String) -> Result<Void, Error> {
        do {
            let node = try ODNode(session: ODSession.default(), type: ODNodeType(kODNodeTypeAuthentication))
            let query = try ODQuery(node: node, forRecordTypes: kODRecordTypeUsers,
                                    attribute: kODAttributeTypeRecordName,
                                    matchType: ODMatchType(kODMatchEqualTo), queryValues: user,
                                    returnAttributes: kODAttributeTypeNativeOnly, maximumResults: 1)
            guard let record = try query.resultsAllowingPartial(false).first as? ODRecord else {
                return .failure(AccountError.credentialsRejected)
            }
            try record.verifyPassword(password)
            return .success(())
        } catch let error as NSError where error.domain == "com.apple.OpenDirectory" {
            // Unknown account and wrong password answer alike: the caller
            // learns whether the pair was wrong, not which half.
            return .failure(AccountError.credentialsRejected)
        } catch {
            return .failure(error)
        }
    }

    enum AccountError: LocalizedError {
        case credentialsRejected
        case lockedOut(seconds: Int)

        var errorDescription: String? {
            switch self {
            case .credentialsRejected:
                return "That user name or password wasn't right."
            case .lockedOut(let seconds):
                return "Too many attempts. Try again in \(seconds) seconds."
            }
        }
    }
}
#endif