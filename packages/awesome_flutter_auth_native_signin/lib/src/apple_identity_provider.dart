import 'package:awesome_flutter_auth/awesome_flutter_auth.dart';
import 'package:flutter/foundation.dart';
import 'package:sign_in_with_apple/sign_in_with_apple.dart';

/// Sign in with Apple (sign_in_with_apple 8) as a [NativeIdentityProvider]:
/// the platform SDK signs the person in and its id token, authorization code
/// and name are exchanged with `AuthClient.signInWithNativeProvider` at
/// `POST /oauth/apple/native` (awesome-go-auth 0.23+ `apple` preset).
///
/// ```dart
/// final result = await auth.signInWithNativeProvider(AppleIdentityProvider());
/// ```
///
/// - **iOS and macOS**: Apple's native sheet. The id token's `aud` is the
///   app's bundle id.
/// - **Web**: Sign in with Apple JS in popup mode, which needs
///   [webAuthenticationOptions] (the Services ID and its registered return
///   URL). Without them [obtainCredential] throws
///   [NativeSignInException.unavailable].
/// - **Android and other platforms**: unavailable. On Android the plugin
///   signs in through a browser page whose answer Apple posts
///   (`response_mode=form_post`) to a server callback, which the
///   awesome-lang-auth servers do not have yet.
///
/// The name ([NativeCredential.givenName], [NativeCredential.familyName]) is
/// returned by Apple only on the first authorization of the app; the server
/// uses it when it creates the account.
class AppleIdentityProvider implements NativeIdentityProvider {
  AppleIdentityProvider({
    this.scopes = const [
      AppleIDAuthorizationScopes.email,
      AppleIDAuthorizationScopes.fullName,
    ],
    this.webAuthenticationOptions,
  });

  /// What Apple is asked for. Name and address come only on the first
  /// authorization.
  final List<AppleIDAuthorizationScopes> scopes;

  /// Web only: the Services ID and the return URL registered for it.
  final WebAuthenticationOptions? webAuthenticationOptions;

  @override
  String get name => 'apple';

  /// Whether [obtainCredential] can sign in on this platform with this
  /// configuration.
  bool get isSupportedHere {
    if (kIsWeb) return webAuthenticationOptions != null;
    return defaultTargetPlatform == TargetPlatform.iOS ||
        defaultTargetPlatform == TargetPlatform.macOS;
  }

  /// Shows Sign in with Apple with [hashedNonce] as the request's nonce,
  /// which Apple writes into the id token's `nonce` claim.
  ///
  /// Throws [NativeSignInException]: `cancelled` when the person closes the
  /// sheet, `unavailable` where [isSupportedHere] is `false` or the device
  /// cannot use it, `failed` otherwise (code
  /// `sign_in_with_apple.<AuthorizationErrorCode>` or `ID_TOKEN_MISSING`).
  @override
  Future<NativeCredential> obtainCredential(
      {required String hashedNonce}) async {
    if (!isSupportedHere) {
      throw NativeSignInException.unavailable(
        kIsWeb
            ? 'Sign in with Apple on the web needs webAuthenticationOptions'
            : 'Sign in with Apple is not available on '
                '${defaultTargetPlatform.name}',
      );
    }
    final AuthorizationCredentialAppleID credential;
    try {
      credential = await SignInWithApple.getAppleIDCredential(
        scopes: scopes,
        nonce: hashedNonce,
        webAuthenticationOptions: kIsWeb ? webAuthenticationOptions : null,
      );
    } on SignInWithAppleAuthorizationException catch (e) {
      if (e.code == AuthorizationErrorCode.canceled) {
        throw NativeSignInException.cancelled(e.message);
      }
      throw NativeSignInException.failed(e.message,
          code: 'sign_in_with_apple.${e.code.name}');
    } on SignInWithAppleNotSupportedException catch (e) {
      throw NativeSignInException.unavailable(e.message);
    } on SignInWithAppleException catch (e) {
      throw NativeSignInException.failed('$e',
          code: 'sign_in_with_apple.error');
    }
    final idToken = credential.identityToken;
    if (idToken == null || idToken.isEmpty) {
      throw const NativeSignInException.failed(
        'Apple returned no id token',
        code: 'ID_TOKEN_MISSING',
      );
    }
    return NativeCredential(
      idToken: idToken,
      authorizationCode: credential.authorizationCode,
      givenName: credential.givenName,
      familyName: credential.familyName,
    );
  }
}
