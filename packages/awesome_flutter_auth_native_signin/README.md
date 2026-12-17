# awesome_flutter_auth_native_signin

Google Sign-In and Sign in with Apple for
[awesome_flutter_auth](../../README.md#native-sign-in-google-apple): the
platform SDK signs the person in, and `AuthClient.signInWithNativeProvider`
exchanges its id token for the awesome-lang-auth server's session at
`POST /oauth/{provider}/native`.

Not published to pub.dev yet: it depends on `awesome_flutter_auth` by path.
Use it as a git dependency (`path: packages/awesome_flutter_auth_native_signin`).

## Google (`GoogleIdentityProvider`, google_sign_in 7.2.0)

```dart
final google = GoogleIdentityProvider(serverClientId: '<web client id>');
final result = await auth.signInWithNativeProvider(google);
```

| Platform | How | Token `aud` the server must accept |
|---|---|---|
| Android | Credential Manager sheet; needs `serverClientId` | the web (server) client id |
| iOS | Google Sign-In sheet; `clientId` or `GIDClientID` in Info.plist | `serverClientId` when set, else the iOS client id |
| Web | Google's rendered button only: `initializeForButton(nonce)` + `buttonCredentials` | the web client id |

Each `obtainCredential` initialises the platform with that attempt's nonce
hash and then authenticates (the Android and iOS implementations store the
parameters and read them on the next authentication). Do not call
`GoogleSignIn.instance.initialize` elsewhere in the app with another nonce.

Errors: `canceled` → `NativeSignInStep.cancelled`; `uiUnavailable` →
`unavailable`; anything else → `failed` with `google_sign_in.<code>`.

## Apple (`AppleIdentityProvider`, sign_in_with_apple 8.1.0)

```dart
final result = await auth.signInWithNativeProvider(AppleIdentityProvider());
```

| Platform | How |
|---|---|
| iOS, macOS | Apple's native sheet; the token `aud` is the bundle id |
| Web | Sign in with Apple JS popup; pass `webAuthenticationOptions` (Services ID and its return URL) |
| Android, others | `unavailable`: Apple answers there with a `form_post` to a server callback, which the servers do not have yet |

The credential's `authorizationCode` is sent so the server can revoke the
grant when the account is deleted; `givenName` / `familyName` arrive only on
the first authorization of the app and are used when the account is created.

## Tests

`flutter test` fakes the platform side: `GoogleSignInPlatform` (the seam of
google_sign_in's federated implementations) and the
`com.aboutyou.dart_packages.sign_in_with_apple` method channel. Each test
signs in against a fake realm that checks the token's issuer and audience,
that its `nonce` claim is the SHA-256 of the raw nonce sent, and single use.
No real provider is called and no key is involved.
