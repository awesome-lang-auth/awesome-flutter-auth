import '../auth_user.dart';

/// Generic result type for auth operations.
///
/// [T] is the type of the success data payload.
class AuthResult<T> {
  /// Whether the operation succeeded.
  final bool success;

  /// The data payload on success, or `null` on failure.
  final T? data;

  /// A human-readable error message on failure, or `null` on success.
  final String? error;

  /// An optional machine-readable error code (e.g. `"SESSION_REVOKED"`).
  final String? errorCode;

  /// The HTTP status code of the response that caused the failure, or `null`.
  final int? statusCode;

  const AuthResult._({
    required this.success,
    this.data,
    this.error,
    this.errorCode,
    this.statusCode,
  });

  /// Creates a successful result with optional [data].
  factory AuthResult.success([T? data]) =>
      AuthResult._(success: true, data: data);

  /// Creates a failed result with the given [error] message and optional [errorCode] and [statusCode].
  factory AuthResult.failure(
    String error, {
    String? errorCode,
    int? statusCode,
  }) =>
      AuthResult._(
        success: false,
        error: error,
        errorCode: errorCode,
        statusCode: statusCode,
      );

  @override
  String toString() =>
      'AuthResult(success: $success, data: $data, error: $error, errorCode: $errorCode, statusCode: $statusCode)';
}

/// Result returned by [AuthClient.login].
class LoginResult extends AuthResult<AuthUser> {
  /// Whether the login requires a two-factor authentication step.
  final bool requires2fa;

  /// Whether the user needs to set up 2FA before proceeding.
  ///
  /// Set only from a 200/201 login answer that carries both
  /// `requiresTwoFactor: true` and `requires2FASetup: true`. The
  /// awesome-lang-auth servers answer a forced enrolment with
  /// `403 {"requires2FASetup": true, "code": "2FA_SETUP_REQUIRED"}` instead,
  /// which `AuthClient.login()` returns as a plain failure with this flag
  /// `false`.
  final bool requires2FASetup;

  /// Temporary token used to complete the 2FA flow.
  final String? tempToken;

  /// The 2FA methods available to the user (e.g. `['totp', 'sms', 'magic-link']`).
  final List<String> availableMethods;

  const LoginResult._({
    required super.success,
    super.data,
    super.error,
    super.errorCode,
    super.statusCode,
    this.requires2fa = false,
    this.requires2FASetup = false,
    this.tempToken,
    this.availableMethods = const [],
  }) : super._();

  factory LoginResult.authenticated(AuthUser user) => LoginResult._(
        success: true,
        data: user,
      );

  factory LoginResult.requires2FA({
    required String tempToken,
    required List<String> availableMethods,
    bool requires2FASetup = false,
  }) =>
      LoginResult._(
        success: true,
        requires2fa: true,
        requires2FASetup: requires2FASetup,
        tempToken: tempToken,
        availableMethods: availableMethods,
      );

  factory LoginResult.failure(
    String error, {
    String? errorCode,
    int? statusCode,
  }) =>
      LoginResult._(
        success: false,
        error: error,
        errorCode: errorCode,
        statusCode: statusCode,
      );
}

/// Data returned when setting up TOTP two-factor authentication.
/// Where `AuthClient.completeConflictLinking` left the account-conflict flow.
enum ConflictLinkStep {
  /// The provider identity is linked and the session is open
  /// ([AuthResult.data] is the user).
  loggedIn,

  /// The provider identity is linked but the server opened no session (for
  /// example a server that does not sign in after linking). Sign in again.
  linked,

  /// Nothing is linked yet: the server asks for the account's second contact
  /// first (`403 LINK_SECOND_FACTOR_REQUIRED`, awesome-go-auth
  /// `Config.LinkSecondFactor`). Call `AuthClient.completeConflictLinking`
  /// again with the same token and a code for one of
  /// [ConflictLinkResult.availableMethods]; for `sms`, first with
  /// `method: 'sms'` alone to have the code sent. The emailed token stays
  /// valid until a code is checked; a wrong code burns it.
  secondFactorRequired,

  /// The provider identity is linked and the account has a second factor:
  /// finish the sign-in like a [LoginResult] with `requires2fa`, with
  /// [ConflictLinkResult.tempToken] and one of
  /// [ConflictLinkResult.availableMethods] (`validate2fa`, `validateSms`,
  /// `send2faSms`). With [ConflictLinkResult.requires2FASetup] the account must
  /// enrol a factor first.
  twoFactorRequired,

  /// The request failed: see [AuthResult.error], [AuthResult.errorCode] (for
  /// example `LINK_SECOND_FACTOR_INVALID`, after which the flow restarts from
  /// the provider sign-in) and [AuthResult.statusCode].
  failed,
}

/// The result of `AuthClient.completeConflictLinking` (`POST /link-verify`
/// with `loginAfterLinking`).
///
/// [success] is `true` for every step but [ConflictLinkStep.failed], as a
/// [LoginResult] that asks for 2FA is a success.
class ConflictLinkResult extends AuthResult<AuthUser> {
  /// Where the flow stands.
  final ConflictLinkStep step;

  /// [ConflictLinkStep.secondFactorRequired]: the second contacts the server
  /// accepts before it links (`totp`, `sms`; never `magic-link`).
  /// [ConflictLinkStep.twoFactorRequired]: the login 2FA methods.
  final List<String> availableMethods;

  /// [ConflictLinkStep.secondFactorRequired]: an SMS code was sent.
  final bool codeSent;

  /// [ConflictLinkStep.twoFactorRequired]: the temp token for the 2FA calls.
  final String? tempToken;

  /// [ConflictLinkStep.twoFactorRequired]: the account must enrol a second
  /// factor before it can sign in (`2FA_SETUP_REQUIRED`).
  final bool requires2FASetup;

  ConflictLinkResult._({
    required this.step,
    super.data,
    super.error,
    super.errorCode,
    super.statusCode,
    this.availableMethods = const [],
    this.codeSent = false,
    this.tempToken,
    this.requires2FASetup = false,
  }) : super._(success: step != ConflictLinkStep.failed);

  factory ConflictLinkResult.loggedIn(AuthUser user) =>
      ConflictLinkResult._(step: ConflictLinkStep.loggedIn, data: user);

  factory ConflictLinkResult.linked() =>
      ConflictLinkResult._(step: ConflictLinkStep.linked);

  factory ConflictLinkResult.secondFactorRequired({
    required List<String> availableMethods,
    bool codeSent = false,
  }) =>
      ConflictLinkResult._(
        step: ConflictLinkStep.secondFactorRequired,
        availableMethods: availableMethods,
        codeSent: codeSent,
        errorCode: 'LINK_SECOND_FACTOR_REQUIRED',
        statusCode: 403,
      );

  factory ConflictLinkResult.twoFactorRequired({
    required String tempToken,
    required List<String> availableMethods,
    bool requires2FASetup = false,
  }) =>
      ConflictLinkResult._(
        step: ConflictLinkStep.twoFactorRequired,
        tempToken: tempToken,
        availableMethods: availableMethods,
        requires2FASetup: requires2FASetup,
      );

  factory ConflictLinkResult.failure(
    String error, {
    String? errorCode,
    int? statusCode,
  }) =>
      ConflictLinkResult._(
        step: ConflictLinkStep.failed,
        error: error,
        errorCode: errorCode,
        statusCode: statusCode,
      );

  @override
  String toString() =>
      'ConflictLinkResult(step: ${step.name}, methods: $availableMethods, '
      'codeSent: $codeSent, requires2FASetup: $requires2FASetup, '
      'error: $error, errorCode: $errorCode, statusCode: $statusCode)';
}

class TotpSetupData {
  /// The TOTP secret key, for manual entry in an authenticator app.
  final String secret;

  /// The `otpauth://totp/...` provisioning URI.
  ///
  /// Render your own QR code from it when [qrCode] is `null`. The
  /// awesome-lang-auth servers send it; it is `null` only when a server
  /// leaves it out.
  final String? otpauthUrl;

  /// A PNG data URL of the QR code, when the server renders one.
  ///
  /// awesome-node-auth sends it; awesome-go-auth and awesome-lambda-auth do
  /// not, so fall back to [otpauthUrl] or [secret].
  final String? qrCode;

  const TotpSetupData({required this.secret, this.otpauthUrl, this.qrCode});

  /// Builds a [TotpSetupData] from the `POST /2fa/setup` response.
  ///
  /// Throws a [FormatException] when `secret` is missing or not a string;
  /// `otpauthUrl` and `qrCode` are `null` when missing or not strings.
  factory TotpSetupData.fromJson(Map<String, dynamic> json) {
    final secret = json['secret'];
    if (secret is! String) {
      throw const FormatException(
          'TotpSetupData: the response has no "secret" string');
    }
    final otpauthUrl = json['otpauthUrl'];
    final qrCode = json['qrCode'];
    return TotpSetupData(
      secret: secret,
      otpauthUrl: otpauthUrl is String ? otpauthUrl : null,
      qrCode: qrCode is String ? qrCode : null,
    );
  }
}

/// Where a native sign-in (`AuthClient.signInWithNativeProvider`,
/// `AuthClient.exchangeNativeCredential`) ended.
enum NativeSignInStep {
  /// The session is open ([AuthResult.data] is the user);
  /// `AuthEventType.loggedIn` was emitted.
  signedIn,

  /// The account has a second factor: finish like a [LoginResult] with
  /// `requires2fa`, with [NativeSignInResult.tempToken] and one of
  /// [NativeSignInResult.availableMethods] (`validate2fa`, `validateSms`,
  /// `send2faSms`). With [NativeSignInResult.requires2FASetup] the account
  /// must enrol a factor first (`setup2fa(tempToken: …)`).
  twoFactorRequired,

  /// Another account holds the provider's address (`409
  /// OAUTH_ACCOUNT_CONFLICT`). Nothing is linked: call
  /// `requestConflictLinkingEmail(result.email!, result.provider)`, then
  /// `completeConflictLinking` with the emailed token, then sign in with the
  /// provider again — the id token of this attempt is spent.
  accountConflict,

  /// The person closed the provider's sheet or popup. Nothing was sent to the
  /// server.
  cancelled,

  /// The provider cannot sign in on this platform or configuration. Nothing
  /// was sent to the server.
  unavailable,

  /// The provider's SDK or the server refused: see [AuthResult.error],
  /// [AuthResult.errorCode] and [AuthResult.statusCode]. Server codes
  /// include `OAUTH_ID_TOKEN_INVALID`, `OAUTH_NONCE_MISMATCH` (a client bug),
  /// `OAUTH_ID_TOKEN_REPLAYED` (ask the provider for a new token),
  /// `OAUTH_PROVIDER_UNAVAILABLE` (503) and a 404 for a provider the server
  /// does not accept natively.
  failed,
}

/// The result of a native sign-in with a provider's SDK.
///
/// [success] is `true` for [NativeSignInStep.signedIn] and
/// [NativeSignInStep.twoFactorRequired], as a [LoginResult] that asks for
/// 2FA is a success.
class NativeSignInResult extends AuthResult<AuthUser> {
  /// Where the sign-in ended.
  final NativeSignInStep step;

  /// The provider's name on the server (`google`, `apple`).
  final String provider;

  /// [NativeSignInStep.twoFactorRequired]: the temp token for the 2FA calls.
  final String? tempToken;

  /// [NativeSignInStep.twoFactorRequired]: the 2FA methods available.
  final List<String> availableMethods;

  /// [NativeSignInStep.twoFactorRequired]: the account must enrol a second
  /// factor first (`2FA_SETUP_REQUIRED`).
  final bool requires2FASetup;

  /// [NativeSignInStep.accountConflict]: the address another account holds,
  /// for `requestConflictLinkingEmail`.
  final String? email;

  NativeSignInResult._({
    required this.step,
    required this.provider,
    super.data,
    super.error,
    super.errorCode,
    super.statusCode,
    this.tempToken,
    this.availableMethods = const [],
    this.requires2FASetup = false,
    this.email,
  }) : super._(
          success: step == NativeSignInStep.signedIn ||
              step == NativeSignInStep.twoFactorRequired,
        );

  factory NativeSignInResult.signedIn(String provider, AuthUser user) =>
      NativeSignInResult._(
        step: NativeSignInStep.signedIn,
        provider: provider,
        data: user,
      );

  factory NativeSignInResult.twoFactorRequired(
    String provider, {
    required String tempToken,
    required List<String> availableMethods,
    bool requires2FASetup = false,
  }) =>
      NativeSignInResult._(
        step: NativeSignInStep.twoFactorRequired,
        provider: provider,
        tempToken: tempToken,
        availableMethods: availableMethods,
        requires2FASetup: requires2FASetup,
      );

  factory NativeSignInResult.accountConflict(
    String provider, {
    String? email,
    String error = 'An account with this email already exists',
  }) =>
      NativeSignInResult._(
        step: NativeSignInStep.accountConflict,
        provider: provider,
        email: email,
        error: error,
        errorCode: 'OAUTH_ACCOUNT_CONFLICT',
        statusCode: 409,
      );

  factory NativeSignInResult.cancelled(
    String provider, {
    String error = 'Sign-in cancelled',
  }) =>
      NativeSignInResult._(
        step: NativeSignInStep.cancelled,
        provider: provider,
        error: error,
        errorCode: 'NATIVE_SIGN_IN_CANCELLED',
      );

  factory NativeSignInResult.unavailable(
    String provider, {
    required String error,
    String? errorCode,
  }) =>
      NativeSignInResult._(
        step: NativeSignInStep.unavailable,
        provider: provider,
        error: error,
        errorCode: errorCode ?? 'NATIVE_SIGN_IN_UNAVAILABLE',
      );

  factory NativeSignInResult.failure(
    String provider,
    String error, {
    String? errorCode,
    int? statusCode,
  }) =>
      NativeSignInResult._(
        step: NativeSignInStep.failed,
        provider: provider,
        error: error,
        errorCode: errorCode,
        statusCode: statusCode,
      );

  @override
  String toString() =>
      'NativeSignInResult(step: ${step.name}, provider: $provider, '
      'methods: $availableMethods, requires2FASetup: $requires2FASetup, '
      'error: $error, errorCode: $errorCode, statusCode: $statusCode)';
}
