// A3: the 403 2FA_SETUP_REQUIRED answer of POST /login (a second factor is
// mandatory and the account has none) is parsed into the enrolment state.
import 'package:test/test.dart';

import 'package:awesome_flutter_auth/src/auth_events.dart';

import 'support/fake_server.dart';

FakeServer _forcedEnrolmentServer() => FakeServer((request) async {
      switch (request.url.path) {
        case '/auth/login':
          return jsonResp(403, {
            'requires2FASetup': true,
            'tempToken': 'enrol-1',
            'code': '2FA_SETUP_REQUIRED',
          });
      }
      return jsonResp(401, {'error': 'Unauthorized'});
    });

void main() {
  for (final mode in clientModes.entries) {
    group('A3: forced 2FA enrolment (${mode.key})', () {
      test('a 403 2FA_SETUP_REQUIRED login is parsed into the enrolment state',
          () async {
        final server = _forcedEnrolmentServer();
        final client = mode.value(server);
        final events = recordEvents(client);

        final result = await client.login('test@example.com', 'pw');
        await settle();

        expect(result.requires2fa, isTrue);
        expect(result.requires2FASetup, isTrue);
        expect(result.tempToken, 'enrol-1');
        expect(result.availableMethods, isEmpty);
        expect(client.state.isAuthenticated, isFalse);
        // No session yet: nothing to check, refresh or log out.
        expect(server.to('/auth/me'), isEmpty);
        expect(server.to('/auth/refresh'), isEmpty);
        expect(events, isEmpty);
      });

      test('a 403 without requires2FASetup stays a plain failure', () async {
        final server = FakeServer((request) async => jsonResp(403, {
              'error': 'Email not verified',
              'code': 'EMAIL_VERIFICATION_REQUIRED',
            }));
        final client = mode.value(server);

        final result = await client.login('test@example.com', 'pw');

        expect(result.success, isFalse);
        expect(result.requires2fa, isFalse);
        expect(result.requires2FASetup, isFalse);
        expect(result.errorCode, 'EMAIL_VERIFICATION_REQUIRED');
        expect(result.statusCode, 403);
      });

      test('the 200 setup shape keeps working', () async {
        final server = FakeServer((request) async => jsonResp(200, {
              'requiresTwoFactor': true,
              'requires2FASetup': true,
              'tempToken': 'enrol-2',
              'available2faMethods': <String>[],
            }));
        final client = mode.value(server);
        final events = recordEvents(client);

        final result = await client.login('test@example.com', 'pw');
        await settle();

        expect(result.requires2fa, isTrue);
        expect(result.requires2FASetup, isTrue);
        expect(result.tempToken, 'enrol-2');
        expect(events.where((e) => e.type == AuthEventType.loggedIn), isEmpty);
      });
    });
  }
}
