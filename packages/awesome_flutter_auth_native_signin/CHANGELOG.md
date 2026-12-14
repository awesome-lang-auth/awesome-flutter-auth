# Changelog

## 0.1.0 (unreleased)

- `GoogleIdentityProvider` (google_sign_in 7.2.0): Android and iOS sign-in with a nonce per attempt; the web button flow (`initializeForButton`, `buttonCredentials`).
- `AppleIdentityProvider` (sign_in_with_apple 8.1.0): iOS and macOS, the web with `webAuthenticationOptions`; unavailable on Android.
- Tests with the platform faked (`GoogleSignInPlatform`, the Sign in with Apple method channel), each credential exchanged for a session against a fake realm.
