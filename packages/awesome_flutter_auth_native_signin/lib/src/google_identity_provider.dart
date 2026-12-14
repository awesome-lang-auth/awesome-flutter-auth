import 'package:awesome_flutter_auth/awesome_flutter_auth.dart';
// The federated plugin's platform interface: google_sign_in 7 fixes the nonce
// at initialisation, so the adapter drives the platform directly to give
// every attempt its own nonce (see GoogleIdentityProvider.obtainCredential).
// Depending on google_sign_in itself registers the Android, iOS and web
// implementations in the app.
import 'package:google_sign_in_platform_interface/google_sign_in_platform_interface.dart';

/// Google Sign-In (google_sign_in 7) as a [NativeIdentityProvider]: the
/// platform SDK signs the person in and its id token is exchanged with
/// `AuthClient.signInWithNativeProvider` at `POST /oauth/google/native`.
///
/// ```dart
/// final google = GoogleIdentityProvider(serverClientId: webClientId);
/// final result = await auth.signInWithNativeProvider(google);
/// switch (result.step) { … }
/// ```
///
/// - **Android and iOS** ([supportsInteractiveSignIn] is `true`):
///   [obtainCredential] shows Google's sheet. The id token's `aud` is the
///   [serverClientId] on Android (and on iOS when set), else the iOS client
///   id: the server must list it in `oauth.providers.google.native.audiences`.
/// - **Web**: Google's SDK signs in only from its own rendered button, so
///   [obtainCredential] throws [NativeSignInException.unavailable]. Call
///   [initializeForButton] once with a [NativeSignInNonce], render the button
///   (`renderButton` of `package:google_sign_in_web/web_only.dart`), and
///   exchange each of [buttonCredentials] with
///   `AuthClient.exchangeNativeCredential('google', credential, rawNonce:
///   nonce.raw)`.
class GoogleIdentityProvider implements NativeIdentityProvider {
  /// [clientId] is the platform client id where the platform needs one in
  /// code (iOS without a plist entry, web); [serverClientId] is the web
  /// client id the server verifies tokens against (Android requires it).
  /// [platform] replaces `GoogleSignInPlatform.instance` (tests).
  GoogleIdentityProvider({
    this.clientId,
    this.serverClientId,
    this.hostedDomain,
    GoogleSignInPlatform? platform,
  }) : _platform = platform;

  final String? clientId;
  final String? serverClientId;

  /// Restricts the account chooser to one Google Workspace domain.
  final String? hostedDomain;

  final GoogleSignInPlatform? _platform;

  GoogleSignInPlatform get _sdk => _platform ?? GoogleSignInPlatform.instance;

  @override
  String get name => 'google';

  /// Whether [obtainCredential] can show Google's sign-in UI here (Android,
  /// iOS); `false` on the web, where the button flow is used.
  bool get supportsInteractiveSignIn => _sdk.supportsAuthenticate();

  /// Shows Google's sign-in and returns its id token, minted for
  /// [hashedNonce].
  ///
  /// Each call initialises the platform with this attempt's nonce, then
  /// authenticates. The Android and iOS implementations of google_sign_in 7
  /// store the initialisation parameters and read them on the next
  /// authentication, so a later initialisation replaces the nonce.
  ///
  /// Throws [NativeSignInException]: `cancelled` when the person closes the
  /// sheet, `unavailable` on the web or when no UI can be shown, `failed`
  /// otherwise (code `google_sign_in.<GoogleSignInExceptionCode>` or
  /// `ID_TOKEN_MISSING`).
  @override
  Future<NativeCredential> obtainCredential({required String hashedNonce}) =>
      throw UnimplementedError('U1c: not implemented yet');

  /// Web: initialises Google's SDK once for its button.
  Future<void> initializeForButton(NativeSignInNonce nonce) =>
      throw UnimplementedError('U1c: not implemented yet');

  /// Web: the credentials of the sign-ins made with Google's button.
  Stream<NativeCredential> get buttonCredentials =>
      const Stream<NativeCredential>.empty();
}
