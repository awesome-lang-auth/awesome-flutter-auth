/// The kind of page a server redirect or an emailed link opens in the app.
enum AuthRedirectKind {
  /// `/account-conflict?provider=…&code=OAUTH_ACCOUNT_CONFLICT[&email=…]`:
  /// a provider sign-in (OAuth) met an account that already holds the
  /// address. Nothing is linked and no session is open. Offer
  /// `requestConflictLinkingEmail(email, provider)`; the emailed link then
  /// opens a [linkAccount] page.
  accountConflict,

  /// `/2fa?tempToken=…&methods=…[&code=2FA_SETUP_REQUIRED]`: a provider
  /// sign-in of an account that needs its second factor. No session is open
  /// until `validate2fa` / `validateSms` with [AuthRedirect.tempToken]
  /// succeeds.
  twoFactor,

  /// An account-link email (`/link-account#token=…`, or `/link-verify?token=…`):
  /// pass [AuthRedirect.token] to `completeConflictLinking`.
  linkAccount,

  /// A magic-link email (`/magic-link…`): `verifyMagicLink(token)`.
  magicLink,

  /// A password-reset email (`/reset-password`): `resetPassword(pw, token)`.
  resetPassword,

  /// An email-verification email (`/verify-email`): `verifyEmail(token)`.
  verifyEmail,

  /// An email-change email (`/change-email…`): `confirmEmailChange(token)`.
  changeEmail,

  /// Any other path.
  unknown,
}

/// Reads the auth pages a server redirect or an emailed link opens, so an app
/// (a web route or a deep-link handler) can route them without parsing URLs.
///
/// Only the last path segments are looked at, so the same parser works for
/// `https://app.example.com/account-conflict?…`, `/auth/2fa?…`,
/// `/auth/ui/2fa?…` and a custom scheme such as `myapp://auth/link-account#…`.
/// A token is read from the fragment first (`#token=…`, which browsers never
/// send to a server) and then from the query (`?token=…`).
///
/// The values are what the URL says and nothing more: an `email` in an
/// account-conflict URL is for display and for `requestConflictLinkingEmail`;
/// the server decides what it proves.
class AuthRedirect {
  /// What the URL is.
  final AuthRedirectKind kind;

  /// [AuthRedirectKind.accountConflict]: the provider (`google`, …).
  final String? provider;

  /// [AuthRedirectKind.accountConflict]: the address, when the server sent it.
  final String? email;

  /// The `code` query parameter (`OAUTH_ACCOUNT_CONFLICT`,
  /// `2FA_SETUP_REQUIRED`, …), if any.
  final String? code;

  /// The `error` query parameter of a failed provider sign-in, if any.
  final String? error;

  /// [AuthRedirectKind.twoFactor]: the temp token for the 2FA calls.
  final String? tempToken;

  /// [AuthRedirectKind.twoFactor]: the methods (`totp`, `sms`,
  /// `magic-link`), from the comma-separated `methods`.
  final List<String> methods;

  /// The emailed token of the link kinds.
  final String? token;

  const AuthRedirect._({
    required this.kind,
    this.provider,
    this.email,
    this.code,
    this.error,
    this.tempToken,
    this.methods = const [],
    this.token,
  });

  /// [AuthRedirectKind.twoFactor] for an account that must enrol a second
  /// factor first (`code=2FA_SETUP_REQUIRED`). awesome-go-auth then sends a
  /// step-up token that enrols nothing: the account enrols through a password
  /// login (`LoginResult.requires2FASetup`).
  bool get requires2FASetup => code == '2FA_SETUP_REQUIRED';

  /// Parses [uri]. Never throws: an unrecognised URL is
  /// [AuthRedirectKind.unknown].
  factory AuthRedirect.parse(Uri uri) {
    final segments = uri.pathSegments.where((s) => s.isNotEmpty).toList();
    // A custom-scheme deep link (`myapp://link-account#…`) carries the page
    // in the host.
    if (segments.isEmpty && uri.hasAuthority && !_isHttp(uri)) {
      segments.add(uri.host);
    }
    final last = segments.isEmpty ? '' : segments.last;
    final previous = segments.length >= 2 ? segments[segments.length - 2] : '';
    final query = _safeQuery(uri);
    String? param(String name) {
      final value = query[name];
      return (value == null || value.isEmpty) ? null : value;
    }

    String? token() {
      final fromFragment = _safeSplit(uri.fragment)['token'];
      if (fromFragment != null && fromFragment.isNotEmpty) return fromFragment;
      return param('token');
    }

    final AuthRedirectKind kind;
    if (last == 'account-conflict') {
      kind = AuthRedirectKind.accountConflict;
    } else if (last == '2fa') {
      kind = AuthRedirectKind.twoFactor;
    } else if (last == 'link-account' || last == 'link-verify') {
      kind = AuthRedirectKind.linkAccount;
    } else if (last == 'magic-link' ||
        (previous == 'magic-link' && last == 'verify')) {
      kind = AuthRedirectKind.magicLink;
    } else if (last == 'reset-password') {
      kind = AuthRedirectKind.resetPassword;
    } else if (last == 'verify-email') {
      kind = AuthRedirectKind.verifyEmail;
    } else if (last == 'change-email' ||
        (previous == 'change-email' && last == 'confirm')) {
      kind = AuthRedirectKind.changeEmail;
    } else {
      kind = AuthRedirectKind.unknown;
    }

    switch (kind) {
      case AuthRedirectKind.accountConflict:
        return AuthRedirect._(
          kind: kind,
          provider: param('provider'),
          email: param('email'),
          code: param('code'),
          error: param('error'),
        );
      case AuthRedirectKind.twoFactor:
        final methods = (param('methods') ?? '')
            .split(',')
            .map((m) => m.trim())
            .where((m) => m.isNotEmpty)
            .toList();
        return AuthRedirect._(
          kind: kind,
          tempToken: param('tempToken'),
          methods: methods,
          code: param('code'),
          error: param('error'),
        );
      case AuthRedirectKind.unknown:
        return AuthRedirect._(
            kind: kind, code: param('code'), error: param('error'));
      default:
        return AuthRedirect._(kind: kind, token: token(), error: param('error'));
    }
  }

  static bool _isHttp(Uri uri) => uri.scheme == 'http' || uri.scheme == 'https';

  static Map<String, String> _safeQuery(Uri uri) {
    try {
      return uri.queryParameters;
    } catch (_) {
      return const {};
    }
  }

  static Map<String, String> _safeSplit(String fragment) {
    if (fragment.isEmpty) return const {};
    try {
      return Uri.splitQueryString(fragment);
    } catch (_) {
      return const {};
    }
  }

  @override
  String toString() => 'AuthRedirect(kind: ${kind.name}, provider: $provider, '
      'code: $code, methods: $methods, hasToken: ${token != null}, '
      'hasTempToken: ${tempToken != null})';
}
