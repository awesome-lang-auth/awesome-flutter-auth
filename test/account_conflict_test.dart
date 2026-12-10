// The account-conflict flow (OAUTH_ACCOUNT_CONFLICT, then link-request and
// link-verify) against a realm that asks for a second factor: the answers of
// /link-verify that are not a session must not look like an expired session.
import 'package:test/test.dart';

import 'package:awesome_flutter_auth/src/auth_events.dart';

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
  }
}
