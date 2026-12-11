// The account-conflict flow (OAUTH_ACCOUNT_CONFLICT, then link-request and
// link-verify) against a realm that asks for a second factor: the answers of
// /link-verify that are not a session must not look like an expired session.
import 'package:test/test.dart';

import 'package:awesome_flutter_auth/src/auth_events.dart';
import 'package:awesome_flutter_auth/src/auth_options.dart';
import 'package:awesome_flutter_auth/src/http/auth_http_client.dart';
import 'package:awesome_flutter_auth/src/http/token_storage.dart';
import 'package:awesome_flutter_auth/src/models/auth_result.dart';
import 'package:awesome_flutter_auth/src/platform/native_auth_client.dart';

import 'support/fake_server.dart';

void main() {
  for (final mode in clientModes.entries) {
    group('link-verify answers that open no session (${mode.key})', () {
      test('403 LINK_SECOND_FACTOR_REQUIRED: no refresh, no logout', () async {
        final server = FakeServer((request) async {
          if (request.url.path == '/auth/link-verify') {
            return jsonResp(403, {
              'error': 'A second factor is required to link this account',
              'code': 'LINK_SECOND_FACTOR_REQUIRED',
              'requiresLinkSecondFactor': true,
              'available2faMethods': ['totp'],
              'codeSent': false,
            });
          }
          return jsonResp(401, {'error': 'Unauthorized'});
        });
        final client = mode.value(server);
        final events = recordEvents(client);

        final result = await client.verifyConflictLinkingToken('link-tok');
        await settle();

        expect(result.success, isFalse);
        expect(result.errorCode, 'LINK_SECOND_FACTOR_REQUIRED');
        expect(server.to('/auth/refresh'), isEmpty);
        expect(events.where((e) => e.type == AuthEventType.loggedOut),
            isEmpty);
      });

      test('401 LINK_SECOND_FACTOR_INVALID: no refresh, no logout', () async {
        final server = FakeServer((request) async {
          if (request.url.path == '/auth/link-verify') {
            return jsonResp(401, {
              'error': 'Invalid code',
              'code': 'LINK_SECOND_FACTOR_INVALID',
            });
          }
          return jsonResp(401, {'error': 'Unauthorized'});
        });
        final client = mode.value(server);
        final events = recordEvents(client);

        final result = await client.verifyConflictLinkingToken('link-tok');
        await settle();

        expect(result.success, isFalse);
        expect(result.errorCode, 'LINK_SECOND_FACTOR_INVALID');
        expect(server.to('/auth/refresh'), isEmpty);
        expect(events.where((e) => e.type == AuthEventType.loggedOut),
            isEmpty);
      });

      test('200 login challenge after linking: no /me, no refresh, no logout',
          () async {
        final server = FakeServer((request) async {
          if (request.url.path == '/auth/link-verify') {
            return jsonResp(200, {
              'requiresTwoFactor': true,
              'tempToken': 'step-up-1',
              'available2faMethods': ['totp'],
            });
          }
          return jsonResp(401, {'error': 'Unauthorized'});
        });
        final client = mode.value(server);
        final events = recordEvents(client);

        await client.verifyConflictLinkingToken('link-tok');
        await settle();

        expect(server.to('/auth/me'), isEmpty);
        expect(server.to('/auth/refresh'), isEmpty);
        expect(events, isEmpty);
        expect(client.state.isAuthenticated, isFalse);
      });

      test('401 INVALID_MAGIC_LINK: no refresh, no logout', () async {
        final server = FakeServer((request) async => jsonResp(401, {
              'error': 'Invalid or expired magic link',
              'code': 'INVALID_MAGIC_LINK',
            }));
        final client = mode.value(server);
        final events = recordEvents(client);

        final result = await client.verifyMagicLink('bad');
        await settle();

        expect(result.success, isFalse);
        expect(result.errorCode, 'INVALID_MAGIC_LINK');
        expect(server.to('/auth/refresh'), isEmpty);
        expect(events, isEmpty);
      });
    });

    group('completeConflictLinking (${mode.key})', () {
      /// A consumer realm (awesome-go-auth, LinkSecondFactor on): the account
      /// has TOTP, so link-verify asks for it, then links and signs in.
      FakeServer realm({String validCode = '654321'}) {
        var linked = false;
        return FakeServer((request) async {
          switch (request.url.path) {
            case '/auth/link-verify':
              final body = FakeServer.bodyOf(request)!;
              if (body['token'] != 'link-tok') {
                return jsonResp(400, {
                  'error': 'Invalid or expired link token',
                  'code': 'INVALID_LINK_TOKEN',
                });
              }
              if (body['code'] == null) {
                return jsonResp(403, {
                  'error': 'A second factor is required to link this account',
                  'code': 'LINK_SECOND_FACTOR_REQUIRED',
                  'requiresLinkSecondFactor': true,
                  'available2faMethods': ['totp', 'sms'],
                  'codeSent': body['method'] == 'sms',
                });
              }
              if (body['code'] != validCode) {
                return jsonResp(401, {
                  'error': 'Invalid code',
                  'code': 'LINK_SECOND_FACTOR_INVALID',
                });
              }
              linked = true;
              return jsonResp(200, {
                'success': true,
                'accessToken': 'a1',
                'refreshToken': 'r1',
              });
            case '/auth/me':
              return linked
                  ? jsonResp(200, testUser)
                  : jsonResp(401, {'error': 'Unauthorized'});
          }
          return jsonResp(404);
        });
      }

      test('OR-88: second contact first, then linked and signed in', () async {
        final server = realm();
        final client = mode.value(server);
        final events = recordEvents(client);

        final first = await client.completeConflictLinking('link-tok');
        expect(first.success, isTrue);
        expect(first.step, ConflictLinkStep.secondFactorRequired);
        expect(first.availableMethods, ['totp', 'sms']);
        expect(first.codeSent, isFalse);
        expect(client.state.isAuthenticated, isFalse);

        final sms = await client.completeConflictLinking('link-tok',
            method: 'sms');
        expect(sms.step, ConflictLinkStep.secondFactorRequired);
        expect(sms.codeSent, isTrue);

        final done = await client.completeConflictLinking('link-tok',
            method: 'totp', code: '654321');
        await settle();

        expect(done.step, ConflictLinkStep.loggedIn);
        expect(done.data?.email, 'test@example.com');
        expect(client.state.isAuthenticated, isTrue);
        expect(events.map((e) => e.type), [AuthEventType.loggedIn]);
        expect(FakeServer.bodyOf(server.to('/auth/link-verify').last), {
          'token': 'link-tok',
          'loginAfterLinking': true,
          'method': 'totp',
          'code': '654321',
        });
        expect(server.to('/auth/refresh'), isEmpty);
      });

      test('a wrong code is a failure with LINK_SECOND_FACTOR_INVALID',
          () async {
        final server = realm();
        final client = mode.value(server);
        final events = recordEvents(client);

        final result = await client.completeConflictLinking('link-tok',
            method: 'totp', code: '000000');
        await settle();

        expect(result.success, isFalse);
        expect(result.step, ConflictLinkStep.failed);
        expect(result.errorCode, 'LINK_SECOND_FACTOR_INVALID');
        expect(result.statusCode, 401);
        expect(server.to('/auth/refresh'), isEmpty);
        expect(events, isEmpty);
      });

      test('the login challenge after linking carries the temp token',
          () async {
        final server = FakeServer((request) async {
          if (request.url.path == '/auth/link-verify') {
            return jsonResp(200, {
              'requiresTwoFactor': true,
              'tempToken': 'step-up-1',
              'available2faMethods': ['totp'],
            });
          }
          return jsonResp(401, {'error': 'Unauthorized'});
        });
        final client = mode.value(server);

        final result = await client.completeConflictLinking('link-tok');

        expect(result.success, isTrue);
        expect(result.step, ConflictLinkStep.twoFactorRequired);
        expect(result.tempToken, 'step-up-1');
        expect(result.availableMethods, ['totp']);
        expect(result.requires2FASetup, isFalse);
        expect(server.to('/auth/me'), isEmpty);
      });

      test('the forced-enrolment answer after linking', () async {
        final server = FakeServer((request) async => jsonResp(403, {
              'requires2FASetup': true,
              'tempToken': 'enrol-9',
              'code': '2FA_SETUP_REQUIRED',
            }));
        final client = mode.value(server);

        final result = await client.completeConflictLinking('link-tok');

        expect(result.step, ConflictLinkStep.twoFactorRequired);
        expect(result.requires2FASetup, isTrue);
        expect(result.tempToken, 'enrol-9');
      });

      test('linked without a session (no loginAfterLinking support)', () async {
        final server = FakeServer((request) async =>
            request.url.path == '/auth/link-verify'
                ? jsonResp(200, {'success': true})
                : jsonResp(401, {'error': 'Unauthorized'}));
        final client = mode.value(server);
        final events = recordEvents(client);

        final result = await client.completeConflictLinking('link-tok');
        await settle();

        expect(result.step, ConflictLinkStep.linked);
        expect(client.state.isAuthenticated, isFalse);
        expect(server.to('/auth/refresh'), isEmpty);
        expect(events, isEmpty);
      });

      test('verifyConflictLinkingToken keeps its contract', () async {
        final server = realm();
        final client = mode.value(server);

        final asked = await client.verifyConflictLinkingToken('link-tok');
        expect(asked.success, isFalse);
        expect(asked.errorCode, 'LINK_SECOND_FACTOR_REQUIRED');
        expect(asked.statusCode, 403);

        final invalid = await client.verifyConflictLinkingToken('other');
        expect(invalid.success, isFalse);
        expect(invalid.errorCode, 'INVALID_LINK_TOKEN');
      });
    });
  }

  test('native: the session opened by link-verify persists its refresh token',
      () async {
    final storage = InMemoryTokenStorage();
    final server = FakeServer((request) async {
      switch (request.url.path) {
        case '/auth/link-verify':
          return jsonResp(200, {'accessToken': 'a1', 'refreshToken': 'r1'});
        case '/auth/me':
          return jsonResp(200, testUser);
      }
      return jsonResp(404);
    });
    final client = NativeAuthClient(
      const AuthOptions(
        apiPrefix: 'https://api.example.com/auth',
        headless: true,
        initializeOnStartup: false,
      ),
      AuthHttpClient(
        inner: server.client,
        apiPrefix: 'https://api.example.com/auth',
        bearerProvider: storage.readAccessToken,
        bearerSetter: storage.writeAccessToken,
      ),
      storage,
    );

    final result = await client.completeConflictLinking('link-tok');

    expect(result.step, ConflictLinkStep.loggedIn);
    expect(await storage.readRefreshToken(), 'r1');
  });
}
