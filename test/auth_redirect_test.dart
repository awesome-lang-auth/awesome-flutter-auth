import 'package:test/test.dart';

import 'package:awesome_flutter_auth/awesome_flutter_auth.dart';

AuthRedirect _parse(String url) => AuthRedirect.parse(Uri.parse(url));

void main() {
  group('AuthRedirect.parse', () {
    test('account conflict, as awesome-go-auth builds it', () {
      final r = _parse('https://app.example.com/account-conflict'
          '?provider=google&code=OAUTH_ACCOUNT_CONFLICT'
          '&email=o%27brien%2Btag%40example.com');

      expect(r.kind, AuthRedirectKind.accountConflict);
      expect(r.provider, 'google');
      expect(r.code, 'OAUTH_ACCOUNT_CONFLICT');
      expect(r.email, "o'brien+tag@example.com");
      expect(r.token, isNull);
    });

    test('account conflict under a prefix and without an address', () {
      final r = _parse('https://app.example.com/auth/account-conflict'
          '?provider=github&code=OAUTH_ACCOUNT_CONFLICT');

      expect(r.kind, AuthRedirectKind.accountConflict);
      expect(r.provider, 'github');
      expect(r.email, isNull);
    });

    test('2FA after a provider sign-in', () {
      final r = _parse(
          'https://app.example.com/auth/2fa?tempToken=t.k.n&methods=totp%2Csms');

      expect(r.kind, AuthRedirectKind.twoFactor);
      expect(r.tempToken, 't.k.n');
      expect(r.methods, ['totp', 'sms']);
      expect(r.requires2FASetup, isFalse);
    });

    test('2FA under the served UI, enrolment required, no methods', () {
      final r = _parse('https://app.example.com/auth/ui/2fa'
          '?tempToken=t&methods=&code=2FA_SETUP_REQUIRED');

      expect(r.kind, AuthRedirectKind.twoFactor);
      expect(r.methods, isEmpty);
      expect(r.requires2FASetup, isTrue);
    });

    test('account-link email: the token is read from the fragment', () {
      final r = _parse('https://app.example.com/link-account#token=abc123');

      expect(r.kind, AuthRedirectKind.linkAccount);
      expect(r.token, 'abc123');
    });

    test('link-verify with the token in the query', () {
      final r = _parse('https://app.example.com/auth/link-verify?token=q1');

      expect(r.kind, AuthRedirectKind.linkAccount);
      expect(r.token, 'q1');
    });

    test('the fragment wins over the query', () {
      final r =
          _parse('https://app.example.com/link-account?token=q#token=f');

      expect(r.token, 'f');
    });

    test('custom-scheme deep links', () {
      expect(_parse('myapp://link-account#token=d1').kind,
          AuthRedirectKind.linkAccount);
      expect(_parse('myapp://link-account#token=d1').token, 'd1');
      expect(_parse('myapp://auth/magic-link?token=m1').kind,
          AuthRedirectKind.magicLink);
    });

    test('the other emailed links', () {
      expect(_parse('https://a.example/magic-link/verify?token=m').kind,
          AuthRedirectKind.magicLink);
      expect(_parse('https://a.example/reset-password#token=r').kind,
          AuthRedirectKind.resetPassword);
      expect(_parse('https://a.example/reset-password#token=r').token, 'r');
      expect(_parse('https://a.example/verify-email?token=v').kind,
          AuthRedirectKind.verifyEmail);
      expect(_parse('https://a.example/change-email#token=c').kind,
          AuthRedirectKind.changeEmail);
      expect(_parse('https://a.example/change-email/confirm?token=c').kind,
          AuthRedirectKind.changeEmail);
    });

    test('anything else is unknown, and a link without token has none', () {
      expect(_parse('https://a.example/').kind, AuthRedirectKind.unknown);
      expect(_parse('https://a.example/home?error=access_denied').error,
          'access_denied');
      expect(_parse('https://a.example/link-account').token, isNull);
      expect(_parse('https://a.example/link-account#token=').token, isNull);
    });

    test('a malformed fragment does not throw', () {
      final r = _parse('https://a.example/link-account#token=%E0%A4');

      expect(r.kind, AuthRedirectKind.linkAccount);
    });
  });
}
