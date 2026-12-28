import Foundation
import Observation

enum AppLanguage: String, CaseIterable {
    case system, english = "en", russian = "ru"

    func code(preferred: [String] = Locale.preferredLanguages) -> String {
        guard self == .system else { return rawValue }
        return Bundle.preferredLocalizations(from: ["en", "ru"], forPreferences: preferred).first ?? "en"
    }
}

@MainActor @Observable
final class InterfaceLanguage {
    static let shared = InterfaceLanguage()
    private static let key = "hide.interface.language"
    private let defaults: UserDefaults
    var choice: AppLanguage {
        didSet {
            locale = Locale(identifier: choice.code())
            defaults.set(choice.rawValue, forKey: Self.key)
        }
    }

    private(set) var locale: Locale

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        let initial = defaults.string(forKey: Self.key).flatMap(AppLanguage.init) ?? .system
        choice = initial
        locale = Locale(identifier: initial.code())
    }


    private static let russian: Bundle? = {
        #if SWIFT_PACKAGE
        let resources = Bundle.module
        #else
        let resources = Bundle.main
        #endif
        return resources.url(forResource: "ru", withExtension: "lproj").flatMap(Bundle.init(url:))
    }()

    func text(_ key: String) -> String {
        guard locale.identifier == "ru", let bundle = Self.russian else { return key }
        return bundle.localizedString(forKey: key, value: key, table: nil)
    }
}

// Store only the language preference. Keep profile values and imported names verbatim.
@MainActor func tr(_ key: String, _ arguments: Any...) -> String {
    let template = InterfaceLanguage.shared.text(key)
    guard !arguments.isEmpty else { return template }
    return String(format: template, arguments: arguments.map { String(describing: $0) })
}
