import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import '../auth_client.dart';
import '../auth_events.dart';
import '../auth_options.dart';
import '../auth_state.dart';
import '../auth_user.dart';
import '../http/auth_http_client.dart';
import '../models/auth_result.dart';
import '../models/session_info.dart';
import '../models/ui_config.dart';
import '../native_sign_in.dart';

/// Shared implementation of [AuthClient] used by both web and native platform
/// clients. Sub-classes supply a platform-configured [AuthHttpClient] and may
/// override [redirectToLogin] for platform-specific redirect behaviour.
///
/// Note: [options] and [handleLogout] are intentionally non-private so they
/// can be accessed by sub-classes located in other libraries.
abstract class BaseAuthClient implements AuthClient {
  // Non-private so sub-classes in sibling libraries can read them.
  final AuthOptions options;
  @override
  final AuthHttpClient httpClient;

  final AuthState _state = AuthState();
  final StreamController<AuthEvent> _eventsController =
      StreamController<AuthEvent>.broadcast();

  BaseAuthClient(this.options, this.httpClient) {
    httpClient.setRefreshHandler(doRefresh);
    httpClient.setLogoutHandler(
        ({bool revoked = false}) => handleLogout(revoked: revoked));

    if (options.initializeOnStartup) {
      _initialize();
    }
  }

  void _initialize() {
    // Note: `initialized` is emitted regardless of whether checkSession()
    // succeeds or fails. It signals that the first session check has completed,
    // not that the user is authenticated. Check `state.isAuthenticated` separately.
    checkSession().then((_) {
      _state.setInitialized();
      _eventsController.add(const AuthEvent(type: AuthEventType.initialized));
    }).catchError((_) {
      _state.setInitialized();
      _eventsController.add(const AuthEvent(type: AuthEventType.initialized));
    });
  }

  @override
  AuthState get state => _state;

  @override
  Stream<AuthEvent> get events => _eventsController.stream;

  // -------------------------------------------------------------------------
  // Refresh handler
  // -------------------------------------------------------------------------

  Future<bool> doRefresh() => httpClient.callRefreshEndpoint();

  // -------------------------------------------------------------------------
  // Logout handler (accessible from sibling libraries)
  // -------------------------------------------------------------------------

  Future<void> handleLogout({bool revoked = false}) async {
    httpClient.markSessionEnded();
    _state.setUser(null);
    _eventsController.add(AuthEvent(
      type: revoked ? AuthEventType.sessionRevoked : AuthEventType.loggedOut,
    ));

    if (!options.headless) {
      redirectToLogin();
    }
  }

  /// Override in sub-classes to perform a platform-specific redirect.
  void redirectToLogin() {}

  // -------------------------------------------------------------------------
  // Helpers
  // -------------------------------------------------------------------------

  Map<String, dynamic>? _parseBody(http.Response response) {
    if (response.body.isEmpty) return null;
    try {
      final decoded = jsonDecode(response.body);
      if (decoded is Map<String, dynamic>) return decoded;
    } catch (_) {}
    return null;
  }

  String _errorMessage(http.Response response) {
    final body = _parseBody(response);
    if (body != null) {
      final msg = body['message'];
      if (msg is String && msg.isNotEmpty) return msg;
      final err = body['error'];
      if (err is String && err.isNotEmpty) return err;
      if (err is Map) {
        final nestedMsg = err['message'];
        if (nestedMsg is String && nestedMsg.isNotEmpty) return nestedMsg;
      }
      return 'Request failed (${response.statusCode})';
    }
    return 'Request failed (${response.statusCode})';
  }

  String? _errorCode(http.Response response) {
    final body = _parseBody(response);
    if (body != null) {
      final code = body['code'];
      if (code is String && code.isNotEmpty) return code;
      final error = body['error'];
      if (error is String && error.isNotEmpty) return error;
      if (error is Map) {
        final nestedCode = error['code'];
        if (nestedCode is String && nestedCode.isNotEmpty) return nestedCode;
      }
    }
    return null;
  }

  static List<String> _stringList(Object? raw) =>
      raw is List ? raw.whereType<String>().toList() : const <String>[];

  AuthResult<T> _failure<T>(http.Response response) => AuthResult<T>.failure(
        _errorMessage(response),
        errorCode: _errorCode(response),
        statusCode: response.statusCode,
      );

  // -------------------------------------------------------------------------
  // Session
  // -------------------------------------------------------------------------

  @override
  Future<AuthUser?> checkSession() async {
    try {
      final response = await httpClient.apiGet('/me');
      if (response.statusCode == 200) {
        final data = _parseBody(response);
        if (data != null) {
          final user = AuthUser.fromJson(data);
          _state.setUser(user);
          return user;
        }
      } else {
        _state.setUser(null);
      }
    } catch (_) {
      _state.setUser(null);
    }
    return null;
  }

  Future<void> _emitLoggedInEvent() async {
    final user = await checkSession();
    if (user != null) {
      _eventsController.add(AuthEvent(type: AuthEventType.loggedIn, user: user));
    }
  }

  /// `GET /me` after a step that may or may not have opened a session (for
  /// example an enrolment with a temp token against a server that does not
  /// sign in on it): a 401/403 means no session, not an expired one, so no
  /// refresh and no logout. On success the user is set and
  /// [AuthEventType.loggedIn] is emitted.
  Future<AuthUser?> _probeNewSession() async {
    try {
      final response =
          await httpClient.apiGet('/me', refreshOnUnauthorized: false);
      if (response.statusCode == 200) {
        final data = _parseBody(response);
        if (data != null) {
          final user = AuthUser.fromJson(data);
          _state.setUser(user);
          _eventsController
              .add(AuthEvent(type: AuthEventType.loggedIn, user: user));
          return user;
        }
      }
    } catch (_) {}
    return null;
  }

  /// The 2FA challenge bodies `POST /login` answers, which `POST /link-verify`
  /// with `loginAfterLinking` answers too:
  /// `200 {"requiresTwoFactor":true,"tempToken":…,"available2faMethods":[…]}`
  /// and the forced-enrolment
  /// `403 {"requires2FASetup":true,"tempToken":…,"code":"2FA_SETUP_REQUIRED"}`.
  /// Returns `null` for any other answer.
  ({String tempToken, List<String> methods, bool setup})? _twoFactorChallenge(
      http.Response response, Map<String, dynamic>? data) {
    if (data == null) return null;
    final rawTempToken = data['tempToken'];
    final tempToken = rawTempToken is String ? rawTempToken : '';
    final ok = response.statusCode == 200 || response.statusCode == 201;
    if (ok && data['requiresTwoFactor'] == true) {
      return (
        tempToken: tempToken,
        // Validated eagerly: non-string entries are dropped (issue #31).
        methods: _stringList(data['available2faMethods']),
        setup: data['requires2FASetup'] == true,
      );
    }
    // A3: the forced-enrolment answer is a 403, and it is not an error.
    if (response.statusCode == 403 &&
        (data['requires2FASetup'] == true ||
            data['code'] == '2FA_SETUP_REQUIRED')) {
      return (
        tempToken: tempToken,
        methods: _stringList(data['available2faMethods']),
        setup: true,
      );
    }
    return null;
  }

  @override
  Future<List<SessionInfo>> getActiveSessions() async {
    final response = await httpClient.apiGet('/sessions');
    if (response.statusCode == 200) {
      final Object? data;
      try {
        data = jsonDecode(response.body);
      } on FormatException {
        // An HTML fallback page or an empty body: nothing to list.
        return [];
      }
      final list = (data is Map<String, dynamic>) ? data['sessions'] : data;
      if (list is List) {
        final sessions = <SessionInfo>[];
        for (final entry in list.whereType<Map<String, dynamic>>()) {
          try {
            sessions.add(SessionInfo.fromJson(entry));
          } on FormatException {
            // No handle means nothing to show or revoke: skip the entry
            // instead of failing the whole list.
          }
        }
        return sessions;
      }
    }
    return [];
  }

  @override
  Future<AuthResult<void>> revokeSession(String sessionHandle) async {
    final response = await httpClient
        .apiDelete('/sessions/${Uri.encodeComponent(sessionHandle)}');
    if (response.statusCode >= 200 && response.statusCode < 300) {
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> cleanupSessions() async {
    final response = await httpClient.apiPost('/sessions/cleanup');
    if (response.statusCode >= 200 && response.statusCode < 300) {
      return AuthResult.success();
    }
    return _failure(response);
  }

  // -------------------------------------------------------------------------
  // Auth
  // -------------------------------------------------------------------------

  @override
  Future<LoginResult> login(String email, String password) async {
    final response = await httpClient.apiPost(
      '/login',
      body: {'email': email, 'password': password},
    );

    final data = _parseBody(response);

    final challenge = _twoFactorChallenge(response, data);
    if (challenge != null) {
      return LoginResult.requires2FA(
        tempToken: challenge.tempToken,
        availableMethods: challenge.methods,
        requires2FASetup: challenge.setup,
      );
    }

    if (response.statusCode == 200 || response.statusCode == 201) {
      final user = await checkSession();
      if (user != null) {
        _eventsController
            .add(AuthEvent(type: AuthEventType.loggedIn, user: user));
        return LoginResult.authenticated(user);
      }
    }

    String? message;
    if (data != null) {
      final msg = data['message'];
      if (msg is String && msg.isNotEmpty) {
        message = msg;
      } else {
        final err = data['error'];
        if (err is String && err.isNotEmpty) {
          message = err;
        } else if (err is Map) {
          final nestedMsg = err['message'];
          if (nestedMsg is String && nestedMsg.isNotEmpty) {
            message = nestedMsg;
          }
        }
      }
    }
    final errorMessage = message ??
        (data != null ? 'Login failed' : 'Login failed (${response.statusCode})');

    return LoginResult.failure(
      errorMessage,
      errorCode: _errorCode(response),
      statusCode: response.statusCode,
    );
  }

  @override
  Future<AuthResult<String>> register(
    String email,
    String password,
    String firstName,
    String lastName,
  ) async {
    final response = await httpClient.apiPost(
      '/register',
      body: {
        'email': email,
        'password': password,
        'firstName': firstName,
        'lastName': lastName,
      },
    );

    final data = _parseBody(response);
    if (response.statusCode >= 200 && response.statusCode < 300) {
      final rawId = data?['userId'] ?? data?['id'];
      final userId = rawId is String ? rawId : rawId?.toString();
      return AuthResult.success(userId);
    }
    return _failure<String>(response);
  }

  @override
  Future<void> logout() async {
    // A refresh in flight completes first, so POST /logout revokes the
    // refreshed session: on web the browser has already stored its cookies,
    // on native its refresh token goes in the logout body (issue #33).
    final generation = httpClient.sessionGeneration;
    await httpClient.waitForRefresh();
    // A failed refresh may have ended the session meanwhile; its logout
    // already ran, so only the server call is left.
    final endedMeanwhile = httpClient.sessionGeneration != generation;
    // Before POST /logout: the server may clear the cookies before its
    // response reaches us, and a 401/403 arriving meanwhile for another
    // request must not trigger a refresh (issue #33).
    httpClient.markSessionEnded();
    // Read before handleLogout() clears the tokens. Bearer mode only: the
    // servers revoke the session by this refresh token when the access
    // token has expired.
    // After an app restart the refresh token is read from the TokenStorage.
    final body = await httpClient.readLogoutBody();
    try {
      await httpClient.apiPost('/logout', body: body);
    } catch (_) {}
    if (endedMeanwhile) return;
    await handleLogout();
  }

  @override
  Future<AuthResult<void>> updateProfile(
      String firstName, String lastName) async {
    final response = await httpClient.apiPatch(
      '/profile',
      body: {'firstName': firstName, 'lastName': lastName},
    );
    if (response.statusCode >= 200 && response.statusCode < 300) {
      await checkSession();
      return AuthResult.success();
    }
    return _failure(response);
  }

  // -------------------------------------------------------------------------
  // Password
  // -------------------------------------------------------------------------

  @override
  Future<AuthResult<void>> forgotPassword(String email) async {
    final response =
        await httpClient.apiPost('/forgot-password', body: {'email': email});
    if (response.statusCode >= 200 && response.statusCode < 300) {
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> resetPassword(String password, String token) async {
    final response = await httpClient.apiPost(
      '/reset-password',
      body: {'password': password, 'token': token},
    );
    if (response.statusCode >= 200 && response.statusCode < 300) {
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> changePassword(
      String currentPassword, String newPassword) async {
    final response = await httpClient.apiPost(
      '/change-password',
      body: {
        'currentPassword': currentPassword,
        'newPassword': newPassword,
      },
    );
    if (response.statusCode >= 200 && response.statusCode < 300) {
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> setPassword(String password) =>
      changePassword('', password);

  // -------------------------------------------------------------------------
  // Magic link
  // -------------------------------------------------------------------------

  @override
  Future<AuthResult<void>> sendMagicLink(String email) async {
    final response =
        await httpClient.apiPost('/magic-link/send', body: {'email': email});
    if (response.statusCode >= 200 && response.statusCode < 300) {
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> verifyMagicLink(String token) async {
    final response =
        await httpClient.apiPost('/magic-link/verify', body: {'token': token});
    if (response.statusCode >= 200 && response.statusCode < 300) {
      await _emitLoggedInEvent();
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> send2faMagicLink(String tempToken) async {
    final response = await httpClient.apiPost('/magic-link/send',
        body: {'tempToken': tempToken, 'mode': '2fa'});
    if (response.statusCode >= 200 && response.statusCode < 300) {
      return AuthResult.success();
    }
    return _failure(response);
  }

  // -------------------------------------------------------------------------
  // SMS / OTP
  // -------------------------------------------------------------------------

  @override
  Future<AuthResult<void>> sendSmsLogin(String email) async {
    final response = await httpClient
        .apiPost('/sms/send', body: {'email': email, 'mode': 'login'});
    if (response.statusCode >= 200 && response.statusCode < 300) {
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> verifySmsLogin(String userId, String code) async {
    final response = await httpClient.apiPost('/sms/verify',
        body: {'userId': userId, 'code': code, 'mode': 'login'});
    if (response.statusCode >= 200 && response.statusCode < 300) {
      await _emitLoggedInEvent();
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> send2faSms(String tempToken) async {
    final response = await httpClient
        .apiPost('/sms/send', body: {'tempToken': tempToken, 'mode': '2fa'});
    if (response.statusCode >= 200 && response.statusCode < 300) {
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> validateSms(String tempToken, String code) async {
    final response = await httpClient.apiPost('/sms/verify',
        body: {'tempToken': tempToken, 'code': code, 'mode': '2fa'});
    if (response.statusCode >= 200 && response.statusCode < 300) {
      await _emitLoggedInEvent();
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> addPhone(String phoneNumber) async {
    final response = await httpClient
        .apiPost('/add-phone', body: {'phoneNumber': phoneNumber});
    if (response.statusCode >= 200 && response.statusCode < 300) {
      await checkSession();
      return AuthResult.success();
    }
    return _failure(response);
  }

  // -------------------------------------------------------------------------
  // TOTP
  // -------------------------------------------------------------------------

  @override
  Future<AuthResult<TotpSetupData>> setup2fa({String? tempToken}) async {
    final response = tempToken == null
        ? await httpClient.apiPost('/2fa/setup')
        : await httpClient.apiPost(
            '/2fa/setup',
            headers: _tempTokenHeaders(tempToken),
            body: {'tempToken': tempToken},
            refreshOnUnauthorized: false,
          );
    if (response.statusCode >= 200 && response.statusCode < 300) {
      final data = _parseBody(response);
      if (data != null) {
        try {
          return AuthResult.success(TotpSetupData.fromJson(data));
        } on FormatException catch (e) {
          return AuthResult.failure(
              'Unexpected 2FA setup response: ${e.message}');
        }
      }
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> verify2faSetup(String code, String secret,
      {String? tempToken}) async {
    if (tempToken == null) {
      final response = await httpClient.apiPost(
        '/2fa/verify-setup',
        body: {'token': code, 'secret': secret},
      );
      if (response.statusCode >= 200 && response.statusCode < 300) {
        await checkSession();
        return AuthResult.success();
      }
      return _failure(response);
    }

    // Forced enrolment (A3): the temp token of the 2FA_SETUP_REQUIRED answer
    // is the credential. awesome-go-auth and awesome-lambda-auth (under
    // EnrolOnLogin) open the session here; awesome-node-auth does not, and
    // the app signs in again.
    final response = await httpClient.apiPost(
      '/2fa/verify-setup',
      headers: _tempTokenHeaders(tempToken),
      body: {'token': code, 'secret': secret, 'tempToken': tempToken},
      refreshOnUnauthorized: false,
    );
    if (response.statusCode >= 200 && response.statusCode < 300) {
      await _probeNewSession();
      return AuthResult.success();
    }
    return _failure(response);
  }

  /// The enrolment routes read the temp token from the body (awesome-go-auth)
  /// or as a bearer credential (awesome-node-auth); both are sent.
  static Map<String, String> _tempTokenHeaders(String tempToken) =>
      {'Authorization': 'Bearer $tempToken'};

  @override
  Future<AuthResult<void>> validate2fa(
      String tempToken, String totpCode) async {
    final response = await httpClient.apiPost(
      '/2fa/verify',
      body: {'tempToken': tempToken, 'totpCode': totpCode},
    );
    if (response.statusCode >= 200 && response.statusCode < 300) {
      await _emitLoggedInEvent();
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> disable2fa() async {
    final response = await httpClient.apiPost('/2fa/disable');
    if (response.statusCode >= 200 && response.statusCode < 300) {
      await checkSession();
      return AuthResult.success();
    }
    return _failure(response);
  }

  // -------------------------------------------------------------------------
  // Email verification
  // -------------------------------------------------------------------------

  @override
  Future<AuthResult<void>> resendVerificationEmail() async {
    final response = await httpClient.apiPost('/send-verification-email');
    if (response.statusCode >= 200 && response.statusCode < 300) {
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> verifyEmail(String token) async {
    final response = await httpClient.apiGet(
      '/verify-email',
      queryParameters: {'token': token},
    );
    if (response.statusCode >= 200 && response.statusCode < 300) {
      await checkSession();
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> requestEmailChange(String newEmail) async {
    final response = await httpClient
        .apiPost('/change-email/request', body: {'newEmail': newEmail});
    if (response.statusCode >= 200 && response.statusCode < 300) {
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> confirmEmailChange(String token) async {
    final response = await httpClient
        .apiPost('/change-email/confirm', body: {'token': token});
    if (response.statusCode >= 200 && response.statusCode < 300) {
      await checkSession();
      _eventsController.add(const AuthEvent(type: AuthEventType.emailChanged));
      return AuthResult.success();
    }
    return _failure(response);
  }

  // -------------------------------------------------------------------------
  // Account linking
  // -------------------------------------------------------------------------

  @override
  Future<AuthResult<void>> requestLinkingEmail(
      String email, String provider) async {
    final response = await httpClient.apiPost(
      '/link-request',
      headers: await httpClient.standaloneCsrfHeaders(),
      body: {'email': email, 'provider': provider},
    );
    if (response.statusCode >= 200 && response.statusCode < 300) {
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> verifyLinkingToken(
      String token, String provider) async {
    final response = await httpClient
        .apiPost('/link-verify', body: {'token': token, 'provider': provider});
    if (response.statusCode >= 200 && response.statusCode < 300) {
      await checkSession();
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> requestConflictLinkingEmail(
      String email, String provider) async {
    // Semantic alias of requestLinkingEmail — the payload is identical.
    // The backend does not receive a discriminator in the body; it infers the
    // context (standard linking vs. conflict-linking) from the presence or
    // absence of a valid auth token in the request.
    // On native, with no session yet, the CSRF pair the servers check on
    // this route (AuthHttpClient.standaloneCsrfHeaders).
    final response = await httpClient.apiPost(
      '/link-request',
      headers: await httpClient.standaloneCsrfHeaders(),
      body: {'email': email, 'provider': provider},
    );
    if (response.statusCode >= 200 && response.statusCode < 300) {
      return AuthResult.success();
    }
    return _failure(response);
  }

  @override
  Future<AuthResult<void>> verifyConflictLinkingToken(String token) async {
    final result = await completeConflictLinking(token);
    switch (result.step) {
      case ConflictLinkStep.loggedIn:
      case ConflictLinkStep.linked:
      case ConflictLinkStep.twoFactorRequired:
        // Linked; with twoFactorRequired the sign-in is not complete:
        // completeConflictLinking() returns the temp token for it.
        return AuthResult.success();
      case ConflictLinkStep.secondFactorRequired:
        return AuthResult.failure(
          result.error ?? 'A second factor is required to link this account',
          errorCode: result.errorCode,
          statusCode: result.statusCode,
        );
      case ConflictLinkStep.failed:
        return AuthResult.failure(
          result.error ?? 'Request failed',
          errorCode: result.errorCode,
          statusCode: result.statusCode,
        );
    }
  }

  @override
  Future<ConflictLinkResult> completeConflictLinking(
    String token, {
    String? method,
    String? code,
  }) async {
    final response = await httpClient.apiPost('/link-verify', body: {
      'token': token,
      'loginAfterLinking': true,
      if (method != null) 'method': method,
      if (code != null) 'code': code,
    });
    final data = _parseBody(response);

    // OR-88: the second contact is asked before anything is linked.
    if (response.statusCode == 403 &&
        data != null &&
        (data['requiresLinkSecondFactor'] == true ||
            data['code'] == 'LINK_SECOND_FACTOR_REQUIRED')) {
      return ConflictLinkResult.secondFactorRequired(
        availableMethods: _stringList(data['available2faMethods']),
        codeSent: data['codeSent'] == true,
      );
    }

    // Linked, and the account needs its second factor to sign in.
    final challenge = _twoFactorChallenge(response, data);
    if (challenge != null) {
      return ConflictLinkResult.twoFactorRequired(
        tempToken: challenge.tempToken,
        availableMethods: challenge.methods,
        requires2FASetup: challenge.setup,
      );
    }

    if (response.statusCode >= 200 && response.statusCode < 300) {
      final user = await _probeNewSession();
      return user != null
          ? ConflictLinkResult.loggedIn(user)
          : ConflictLinkResult.linked();
    }
    return ConflictLinkResult.failure(
      _errorMessage(response),
      errorCode: _errorCode(response),
      statusCode: response.statusCode,
    );
  }

  @override
  Future<List<dynamic>> getLinkedAccounts() async {
    final response = await httpClient.apiGet('/linked-accounts');
    if (response.statusCode == 200) {
      try {
        final data = jsonDecode(response.body);
        if (data is List) return data;
      } catch (_) {}
    }
    return [];
  }

  @override
  Future<AuthResult<void>> unlinkAccount(
      String provider, String providerAccountId) async {
    final response = await httpClient.apiDelete(
        '/linked-accounts/${Uri.encodeComponent(provider)}/'
        '${Uri.encodeComponent(providerAccountId)}');
    if (response.statusCode >= 200 && response.statusCode < 300) {
      await checkSession();
      return AuthResult.success();
    }
    return _failure(response);
  }

  // -------------------------------------------------------------------------
  // Account management
  // -------------------------------------------------------------------------

  /// Resets user and in-memory tokens synchronously and emits
  /// [AuthEventType.loggedOut]; the returned future completes once the
  /// platform-specific cleanup (the token storage on native) is done.
  @override
  Future<void> clearLocalSession() async {
    httpClient.markSessionEnded();
    httpClient.clearTokens();
    _state.setUser(null);
    _eventsController.add(const AuthEvent(type: AuthEventType.loggedOut));
  }

  @override
  Future<AuthResult<void>> deleteAccount({String? path}) async {
    // An empty or blank path means "not set" (issue #31).
    String? nonBlank(String? p) => (p == null || p.trim().isEmpty) ? null : p;
    final customPath = nonBlank(path) ?? nonBlank(options.deleteAccountPath);
    final http.Response response;
    if (customPath != null) {
      final Uri parsed;
      try {
        parsed = Uri.parse(customPath);
      } on FormatException {
        return AuthResult<void>.failure('Invalid deleteAccount path',
            errorCode: 'INVALID_PATH');
      }
      // Scheme-relative paths (`//host/x`, and `/\host/x`, which Uri.parse
      // normalises to `//host/x`) would leave the prefix origin and carry the
      // CSRF token to another host: reject them without sending (issue #31).
      // Only http(s) absolute URLs are accepted.
      if ((!parsed.hasScheme && parsed.hasAuthority) ||
          (parsed.hasScheme &&
              parsed.scheme != 'http' &&
              parsed.scheme != 'https')) {
        return AuthResult<void>.failure('Invalid deleteAccount path',
            errorCode: 'INVALID_PATH');
      }
      final isAbsolute = parsed.hasScheme || parsed.path.startsWith('/');
      response = await httpClient.apiDelete(customPath, isAbsolute: isAbsolute);
    } else {
      response = await httpClient.apiDelete('/account');
    }

    if (response.statusCode >= 200 && response.statusCode < 300) {
      await handleLogout();
      return AuthResult.success();
    }
    return _failure<void>(response);
  }

  // -------------------------------------------------------------------------
  // UI config
  // -------------------------------------------------------------------------

  @override
  Future<UiConfig?> loadUiConfig() async {
    try {
      final response = await httpClient.apiGet('/ui/config');
      if (response.statusCode == 200) {
        final data = _parseBody(response);
        if (data != null) return UiConfig.fromJson(data);
      }
    } catch (_) {}
    return null;
  }

  // -------------------------------------------------------------------------
  // OAuth (redirect-based)
  // -------------------------------------------------------------------------

  @override
  String getOAuthUrl(String provider) =>
      '${options.apiPrefix}/oauth/${Uri.encodeComponent(provider)}';

  @override
  Future<AuthUser?> handleOAuthCallback() async {
    final user = await checkSession();
    if (user != null) {
      _eventsController.add(AuthEvent(type: AuthEventType.loggedIn, user: user));
    }
    return user;
  }

  // -------------------------------------------------------------------------
  // Native sign-in
  // -------------------------------------------------------------------------

  @override
  Future<NativeSignInResult> signInWithNativeProvider(
    NativeIdentityProvider provider, {
    NativeSignInNonce? nonce,
  }) async {
    final name = provider.name;
    final attempt = nonce ?? NativeSignInNonce.generate();
    final NativeCredential credential;
    try {
      credential =
          await provider.obtainCredential(hashedNonce: attempt.hashed);
    } on NativeSignInException catch (e) {
      // Nothing is sent to the server.
      return switch (e.kind) {
        NativeSignInFailureKind.cancelled =>
          NativeSignInResult.cancelled(name, error: e.message),
        NativeSignInFailureKind.unavailable => NativeSignInResult.unavailable(
            name,
            error: e.message,
            errorCode: e.code),
        NativeSignInFailureKind.failed =>
          NativeSignInResult.failure(name, e.message, errorCode: e.code),
      };
    } on Exception catch (e) {
      // An SDK error the provider did not translate (a plugin's plain
      // Exception, a PlatformException): a failure, nothing sent.
      return NativeSignInResult.failure(name, '$e',
          errorCode: 'NATIVE_SIGN_IN_ERROR');
    }
    if (credential.idToken.isEmpty) {
      return NativeSignInResult.failure(
          name, 'The provider returned no id token',
          errorCode: 'ID_TOKEN_MISSING');
    }
    return exchangeNativeCredential(name, credential, rawNonce: attempt.raw);
  }

  @override
  Future<NativeSignInResult> exchangeNativeCredential(
    String provider,
    NativeCredential credential, {
    required String rawNonce,
  }) async {
    if (provider.isEmpty) {
      return NativeSignInResult.failure(provider, 'No provider name',
          errorCode: 'OAUTH_PROVIDER_REQUIRED');
    }
    // The 401/403 answers are about the token (OAUTH_ID_TOKEN_INVALID,
    // OAUTH_NONCE_MISMATCH, OAUTH_ID_TOKEN_REPLAYED), not an expired session.
    final response = await httpClient.apiPost(
      '/oauth/${Uri.encodeComponent(provider)}/native',
      body: credential.toRequestBody(rawNonce),
      refreshOnUnauthorized: false,
    );
    final data = _parseBody(response);

    final challenge = _twoFactorChallenge(response, data);
    if (challenge != null) {
      return NativeSignInResult.twoFactorRequired(
        provider,
        tempToken: challenge.tempToken,
        availableMethods: challenge.methods,
        requires2FASetup: challenge.setup,
      );
    }

    if (response.statusCode == 200 || response.statusCode == 201) {
      final user = await checkSession();
      if (user != null) {
        _eventsController
            .add(AuthEvent(type: AuthEventType.loggedIn, user: user));
        return NativeSignInResult.signedIn(provider, user);
      }
      return NativeSignInResult.failure(
          provider, 'The server opened no session',
          statusCode: response.statusCode);
    }

    final code = _errorCode(response);
    if (response.statusCode == 409 && code == 'OAUTH_ACCOUNT_CONFLICT') {
      final email = data?['email'];
      final conflictProvider = data?['provider'];
      return NativeSignInResult.accountConflict(
        conflictProvider is String && conflictProvider.isNotEmpty
            ? conflictProvider
            : provider,
        email: email is String && email.isNotEmpty ? email : null,
        error: _errorMessage(response),
      );
    }

    return NativeSignInResult.failure(provider, _errorMessage(response),
        errorCode: code, statusCode: response.statusCode);
  }

  // -------------------------------------------------------------------------
  // Dispose
  // -------------------------------------------------------------------------

  void dispose() {
    _state.dispose();
    _eventsController.close();
    httpClient.close();
  }
}
