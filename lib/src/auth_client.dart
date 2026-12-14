import 'dart:async';

import 'package:http/http.dart' as http;

import 'auth_events.dart';
import 'auth_options.dart';
import 'auth_state.dart';
import 'auth_user.dart';
import 'models/auth_result.dart';
import 'models/session_info.dart';
import 'models/ui_config.dart';
import 'native_sign_in.dart';
import 'platform/native_auth_client.dart'
    if (dart.library.js_interop) 'platform/web_auth_client.dart' as platform;

/// Abstract authentication client.
///
/// Use the factory constructor to obtain a platform-appropriate implementation:
///
/// ```dart
/// final auth = AuthClient(AuthOptions(apiPrefix: '/api/auth'));
/// await auth.checkSession();
/// ```
abstract class AuthClient {
  /// Creates a platform-appropriate [AuthClient].
  ///
  /// - On **web** (including WASM): uses cookie-based auth with CSRF protection.
  /// - On **native** (iOS, Android, Desktop): uses Bearer token with
  ///   [InMemoryTokenStorage] (or a custom [TokenStorage]).
  factory AuthClient(
    AuthOptions options, {
    http.Client? httpClient,
  }) {
    return platform.createAuthClient(options, httpClient: httpClient);
  }

  // ---------------------------------------------------------------------------
  // State & events
  // ---------------------------------------------------------------------------

  /// Reactive authentication state (current user, initialization flag).
  AuthState get state;

  /// Stream of lifecycle events (login, logout, session expiry, etc.).
  Stream<AuthEvent> get events;

  // ---------------------------------------------------------------------------
  // Session
  // ---------------------------------------------------------------------------

  /// Checks the current session with the backend and updates [state].
  ///
  /// Returns the authenticated [AuthUser] or `null` when not authenticated.
  Future<AuthUser?> checkSession();

  /// Returns a list of all active sessions for the current user.
  ///
  /// Calls `GET $apiPrefix/sessions`. Returns an empty list when the server
  /// answers anything but 200 or a body that is not JSON, and skips any entry
  /// that carries no `sessionHandle`: see [SessionInfo.fromJson].
  Future<List<SessionInfo>> getActiveSessions();

  /// Revokes the session identified by [sessionHandle].
  Future<AuthResult<void>> revokeSession(String sessionHandle);

  /// Removes all expired and invalid sessions from the server store.
  ///
  /// Calls `POST $apiPrefix/sessions/cleanup`. Useful to call periodically
  /// or from a session-management UI to prune stale entries.
  Future<AuthResult<void>> cleanupSessions();

  // ---------------------------------------------------------------------------
  // Auth
  // ---------------------------------------------------------------------------

  /// Authenticates the user with [email] and [password].
  ///
  /// On success, updates [state] with the authenticated user.
  /// When two-factor authentication is required, [LoginResult.requires2fa] is
  /// `true` and [LoginResult.tempToken] contains the temporary token.
  Future<LoginResult> login(String email, String password);

  /// Registers a new account and returns the new user's ID.
  Future<AuthResult<String>> register(
    String email,
    String password,
    String firstName,
    String lastName,
  );

  /// Logs the current user out and clears [state].
  Future<void> logout();

  /// Updates the current user's profile.
  Future<AuthResult<void>> updateProfile(String firstName, String lastName);

  // ---------------------------------------------------------------------------
  // Password
  // ---------------------------------------------------------------------------

  /// Initiates the password-recovery flow for [email].
  Future<AuthResult<void>> forgotPassword(String email);

  /// Resets the password using a one-time [token] obtained from the recovery email.
  Future<AuthResult<void>> resetPassword(String password, String token);

  /// Changes the authenticated user's password.
  Future<AuthResult<void>> changePassword(
      String currentPassword, String newPassword);

  /// Sets a password for an account that currently has none.
  ///
  /// Calls [changePassword] with an empty string as the current password.
  Future<AuthResult<void>> setPassword(String password);

  // ---------------------------------------------------------------------------
  // Magic link
  // ---------------------------------------------------------------------------

  Future<AuthResult<void>> sendMagicLink(String email);
  Future<AuthResult<void>> verifyMagicLink(String token);
  Future<AuthResult<void>> send2faMagicLink(String tempToken);

  // ---------------------------------------------------------------------------
  // SMS / OTP
  // ---------------------------------------------------------------------------

  Future<AuthResult<void>> sendSmsLogin(String email);
  Future<AuthResult<void>> verifySmsLogin(String userId, String code);
  Future<AuthResult<void>> send2faSms(String tempToken);
  Future<AuthResult<void>> validateSms(String tempToken, String code);
  Future<AuthResult<void>> addPhone(String phoneNumber);

  // ---------------------------------------------------------------------------
  // TOTP (2FA)
  // ---------------------------------------------------------------------------

  /// Starts TOTP enrolment: calls `POST $apiPrefix/2fa/setup`.
  ///
  /// On success the data carries the `secret`, the `otpauthUrl` and, when
  /// the server renders one, the `qrCode`. A response with no `secret`
  /// string is returned as a failure, not thrown.
  ///
  /// Forced enrolment: when [login] returns `requires2FASetup` (the server
  /// demands a second factor and the account has none), pass the result's
  /// `tempToken` as [tempToken]. It is sent in the body and as a bearer
  /// credential, and a 401/403 answer does not trigger a refresh.
  Future<AuthResult<TotpSetupData>> setup2fa({String? tempToken});

  /// Completes TOTP enrolment: calls `POST $apiPrefix/2fa/verify-setup` with
  /// the [code] from the authenticator app and the [secret] of [setup2fa].
  ///
  /// With [tempToken] (forced enrolment, see [setup2fa]) awesome-go-auth and
  /// awesome-lambda-auth open the session on success: the user is set and
  /// [AuthEventType.loggedIn] is emitted. A server that opens no session
  /// (awesome-node-auth) leaves [state] unauthenticated, and the app signs in
  /// again with the new factor.
  Future<AuthResult<void>> verify2faSetup(String code, String secret,
      {String? tempToken});
  Future<AuthResult<void>> validate2fa(String tempToken, String totpCode);
  Future<AuthResult<void>> disable2fa();

  // ---------------------------------------------------------------------------
  // Email verification
  // ---------------------------------------------------------------------------

  Future<AuthResult<void>> resendVerificationEmail();
  Future<AuthResult<void>> verifyEmail(String token);
  Future<AuthResult<void>> requestEmailChange(String newEmail);
  Future<AuthResult<void>> confirmEmailChange(String token);

  // ---------------------------------------------------------------------------
  // Account linking
  // ---------------------------------------------------------------------------

  Future<AuthResult<void>> requestLinkingEmail(String email, String provider);
  Future<AuthResult<void>> verifyLinkingToken(String token, String provider);
  Future<AuthResult<void>> requestConflictLinkingEmail(
      String email, String provider);

  /// Completes the account-conflict flow with the emailed token: calls
  /// `POST $apiPrefix/link-verify` with `loginAfterLinking: true`.
  ///
  /// Returns success when the account is linked, including when the account
  /// still needs its second factor to sign in; use [completeConflictLinking]
  /// to get the temp token for that step and to answer a second-contact
  /// request (`LINK_SECOND_FACTOR_REQUIRED`, returned here as a failure with
  /// that [AuthResult.errorCode]).
  Future<AuthResult<void>> verifyConflictLinkingToken(String token);

  /// Completes the account-conflict flow with the emailed [token]
  /// (`POST $apiPrefix/link-verify`, `loginAfterLinking: true`) and says
  /// where it stands ([ConflictLinkResult.step]):
  ///
  /// - [ConflictLinkStep.loggedIn]: linked and signed in;
  ///   [AuthEventType.loggedIn] is emitted.
  /// - [ConflictLinkStep.secondFactorRequired]: nothing linked yet; call
  ///   again with the same [token] and [method] plus [code] (for `sms`,
  ///   first with [method] alone to send the code).
  /// - [ConflictLinkStep.twoFactorRequired]: linked; finish the sign-in with
  ///   [validate2fa] / [validateSms] and the result's `tempToken`.
  /// - [ConflictLinkStep.linked]: linked, no session; sign in again.
  /// - [ConflictLinkStep.failed]: for example `LINK_SECOND_FACTOR_INVALID`
  ///   (the token is burnt; start again from the provider sign-in).
  ///
  /// The 401/403 answers of `/link-verify` never trigger a refresh or a
  /// logout.
  Future<ConflictLinkResult> completeConflictLinking(
    String token, {
    String? method,
    String? code,
  });
  Future<List<dynamic>> getLinkedAccounts();
  Future<AuthResult<void>> unlinkAccount(
      String provider, String providerAccountId);

  // ---------------------------------------------------------------------------
  // Account management
  // ---------------------------------------------------------------------------

  /// Deletes the current user's account.
  ///
  /// Sends a `DELETE` request to [path] (or [AuthOptions.deleteAccountPath],
  /// falling back to `'/account'` relative to [AuthOptions.apiPrefix]).
  /// On 2xx, resets local session state and redirects to login if not headless.
  Future<AuthResult<void>> deleteAccount({String? path});

  /// Clears the local session state (user, tokens) and emits an
  /// [AuthEventType.loggedOut] event without making a network request or
  /// triggering a redirect.
  ///
  /// User state and event are updated synchronously; the returned future
  /// completes once the persisted tokens are cleared (native [TokenStorage]).
  /// Requests issued before it completes wait for the clear.
  Future<void> clearLocalSession();

  // ---------------------------------------------------------------------------
  // Authenticated HTTP client (interceptor / guard)
  // ---------------------------------------------------------------------------

  /// An [http.Client] that transparently handles authentication for every
  /// request to the backend \u2014 analogous to an Angular `HttpInterceptor`.
  ///
  /// - **Web / WASM**: attaches the CSRF token for same-origin requests;
  ///   the browser manages HttpOnly cookies automatically.
  /// - **Native**: attaches `Authorization: Bearer <token>` and
  ///   `X-Auth-Strategy: bearer`; silently refreshes the token on 401 / 403.
  ///
  /// Use this client for all your own backend API calls so authentication
  /// is handled without any additional setup:
  ///
  /// ```dart
  /// final response = await auth.httpClient.get(Uri.parse('$api/todos'));
  /// ```
  http.Client get httpClient;

  // ---------------------------------------------------------------------------
  // OAuth (redirect-based)
  // ---------------------------------------------------------------------------

  /// Returns the OAuth redirect URL for the given [provider].
  ///
  /// Redirect the user (or open a webview/system browser on native) to this URL
  /// to initiate the OAuth login flow. After the callback, call
  /// [handleOAuthCallback] to pick up the new session.
  ///
  /// Example:
  /// ```dart
  /// final url = auth.getOAuthUrl('github');
  /// // Web: redirect the browser
  /// // Native: open url in a webview or system browser
  /// ```
  String getOAuthUrl(String provider);

  /// Picks up the authenticated session after a successful OAuth callback.
  ///
  /// Call this once the OAuth provider has redirected back to your app (e.g.
  /// in the deep-link or post-redirect handler). Internally calls
  /// [checkSession] and, on success, emits a [AuthEventType.loggedIn] event.
  ///
  /// Returns the authenticated [AuthUser], or `null` when the session could
  /// not be established.
  Future<AuthUser?> handleOAuthCallback();

  // ---------------------------------------------------------------------------
  // Native sign-in (platform SDK → id token → session)
  // ---------------------------------------------------------------------------

  /// Signs the person in with a provider's own SDK (Google Sign-In, Sign in
  /// with Apple) and exchanges its id token for this server's session.
  ///
  /// 1. Generates a [NativeSignInNonce] (or uses [nonce]).
  /// 2. Calls [NativeIdentityProvider.obtainCredential] with its hash.
  /// 3. Calls [exchangeNativeCredential] with the credential and the raw
  ///    nonce.
  ///
  /// Returns a [NativeSignInResult] for every outcome of the provider; a
  /// cancelled or unavailable provider is [NativeSignInStep.cancelled] or
  /// [NativeSignInStep.unavailable], and any other provider error is
  /// [NativeSignInStep.failed] (`NATIVE_SIGN_IN_ERROR` when the provider did
  /// not translate it), all with no request sent. A transport error of the
  /// exchange is thrown, as by [login]. The Flutter
  /// adapters for Google and Apple are in the companion package
  /// `awesome_flutter_auth_native_signin`.
  Future<NativeSignInResult> signInWithNativeProvider(
    NativeIdentityProvider provider, {
    NativeSignInNonce? nonce,
  });

  /// Exchanges a provider's id token for this server's session: calls
  /// `POST $apiPrefix/oauth/{provider}/native` with `idToken`, the raw nonce
  /// ([rawNonce], whose SHA-256 the provider was given) and, when set, the
  /// credential's `authorizationCode`, `givenName` and `familyName`
  /// (awesome-go-auth 0.22+, awesome-lambda-auth 0.5+).
  ///
  /// Use it directly when the app obtains the token itself, for example from
  /// Google's web button. It answers like [login]:
  ///
  /// - [NativeSignInStep.signedIn]: tokens in the body on native, cookies on
  ///   web; the user is set and [AuthEventType.loggedIn] emitted.
  /// - [NativeSignInStep.twoFactorRequired]: the login 2FA challenge, or the
  ///   forced enrolment (`requires2FASetup`).
  /// - [NativeSignInStep.accountConflict]: `409 OAUTH_ACCOUNT_CONFLICT`, with
  ///   the address for [requestConflictLinkingEmail].
  /// - [NativeSignInStep.failed]: any other answer.
  ///
  /// A 401/403 here is the answer about the token, never an expired session:
  /// it triggers no refresh and no logout. Every id token is accepted once;
  /// after any answer, ask the provider for a new one before trying again.
  Future<NativeSignInResult> exchangeNativeCredential(
    String provider,
    NativeCredential credential, {
    required String rawNonce,
  });

  // ---------------------------------------------------------------------------
  // Streaming & UI config
  // ---------------------------------------------------------------------------

  /// Returns a server-sent-events stream from `$apiPrefix/tools/stream`.
  ///
  /// On native platforms this returns [Stream.empty].
  Stream<String> getToolsStream();

  /// Loads the backend UI configuration from `$apiPrefix/ui/config`.
  Future<UiConfig?> loadUiConfig();
}
