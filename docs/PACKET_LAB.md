# macOS packet lab

The packet lab exercises macOS delivery of two synthetic UDP packets to a Network Extension. The provider includes only the routes for `192.0.2.14/32` and `2001:db8:14::14/128`. It counts its test payload and does not change DNS, install a default route or forward packets. The UI preview remains a separate build.

## Verify the build locally

Use Xcode and XcodeGen, then run `./scripts/build-packet-lab.sh`. With no flags the command builds an unsigned `Hide Packet Lab.app` under `.build/packet-lab/Build/Products/Release`. The app embeds the executable system extension in `Contents/Library/SystemExtensions`. The **Inspector** includes the system packet lab panel. Activation requires a signed build.

## Set up signing

1. Make a **Developer ID Application** signing identity available in Keychain on this Mac. If it was created elsewhere, import the existing certificate and private key together from a password-protected `.p12`. If the team has not created a certificate, create one in Xcode under **Settings → Accounts → Manage Certificates** with the role required by Apple. Run `security find-identity -v -p codesigning` to confirm that the identity appears.
2. Open **Certificates, Identifiers & Profiles → Identifiers** in the [Apple Developer account](https://developer.apple.com/account/resources/identifiers/list). Register explicit macOS identifiers for the host app `org.hideclient.packetlab` and the provider `org.hideclient.packetlab.provider` in the same team. Enable the Network Extensions capability for both. The generated Xcode project requests `packet-tunnel-provider-systemextension` on both targets and the system-extension install entitlement on the host app.
3. In **Profiles**, generate one **Developer ID** profile for each identifier, using the same Developer ID Application identity. Download and drag each profile into Xcode. Use profile names that distinguish the two targets, such as `Hide Packet Lab Developer ID` and `Hide Packet Provider Developer ID`.
4. Run the signed build with the installed profile names and team identifier. The team ID is available in the Apple Developer account membership details.

```sh
HIDE_TEAM_ID=YOUR_TEAM_ID \
HIDE_APP_PROFILE='Hide Packet Lab Developer ID' \
HIDE_PROVIDER_PROFILE='Hide Packet Provider Developer ID' \
./scripts/build-packet-lab.sh --signed
```

5. Check the resulting app and its embedded extension with `codesign --verify --strict`. Then install the signed app in **Applications**, open **Inspector**, and choose **Activate test extension**. Approve the request in System Settings if prompted. Start **Run IPv4 and IPv6 checks**. Success requires counts above zero for both IP families. The lab stops its tunnel and removes the temporary VPN configuration after each run.

If the signing command reports that a profile does not include an entitlement, verify the identifier, team and Network Extensions capability and regenerate that profile. Keep the private key in Keychain. Distribution and notarization come after the signed local checks.

[Developer ID certificates](https://developer.apple.com/help/account/certificates/create-developer-id-certificates/) · [Network Extensions entitlement and profile setup](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension?language=objc) · [Provider deployment](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)
