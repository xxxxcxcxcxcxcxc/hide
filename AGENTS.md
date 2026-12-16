# Hide! project instructions

Hide! is an open-source macOS network client for direct distribution outside the Mac App Store. Keep the first release focused on macOS. Defer Windows, iPhone, a hosted service and account infrastructure.

- Collaborate with the maintainer in Russian. Write app copy, accessibility labels, GitHub content, documentation and commit messages in English.
- Follow the approved globe design. Keep proposed features separate from verified behavior. See [.design/brief.md](.design/brief.md) before UI work.
- Use [$hide-macos](.agents/skills/hide-macos/SKILL.md) for product design, implementation and review in this project. Follow local RTK guidance when available. Keep tooling optional for contributors.
- Treat system-wide routing as a release requirement. While protection is active, send all eligible traffic through an allowed tunnel or block it. Never silently fall back to direct egress. Record unavoidable macOS exceptions and untested states.
- Prefer SwiftUI with AppKit where needed. Use Mihomo native TUN as the macOS routing backend. Keep the Network Extension lab as prior research. Verify privileges, licensing and failure behavior before shipping.
- Keep secrets out of Git, logs, screenshots and issues. Use synthetic profiles and reserved addresses. Treat remote subscriptions as untrusted data.
- Keep the README accurate about what ships. Report checks performed and gaps. Separate local commits from publishing, signing and releasing.
