import Foundation

extension Bundle {
    // SwiftPM can look beside the executable or in the original build directory
    // and trap if both are absent. Installed apps carry the bundle in Resources.
    static let hideResources: Bundle = {
        #if SWIFT_PACKAGE
        if main.bundleURL.pathExtension != "app" { return .module }
        #endif
        return main.url(forResource: "Hide_Hide", withExtension: "bundle")
            .flatMap(Bundle.init(url:)) ?? main
    }()
}
