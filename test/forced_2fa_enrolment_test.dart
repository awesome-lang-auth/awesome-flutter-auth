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

      test('the enrolment completes with the temp token and opens the session',
          () async {
        var enrolled = false;
        final server = FakeServer((request) async {
          switch (request.url.path) {
            case '/auth/login':
              return jsonResp(403, {
                'requires2FASetup': true,
                'tempToken': 'enrol-1',
                'code': '2FA_SETUP_REQUIRED',
              });
            case '/auth/2fa/setup':
              return jsonResp(200, {
                'secret': 'JBSWY3DPEHPK3PXP',
                'otpauthUrl': 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP',
              });
            case '/auth/2fa/verify-setup':
              enrolled = true;
              return jsonResp(200, {
                'success': true,
                'accessToken': 'a1',
                'refreshToken': 'r1',
              });
            case '/auth/me':
              return enrolled
                  ? jsonResp(200, testUser)
                  : jsonResp(401, {'error': 'Unauthorized'});
          }
          return jsonResp(404);
        });
        final client = mode.value(server);
        final events = recordEvents(client);

        final login = await client.login('test@example.com', 'pw');
        final setup = await client.setup2fa(tempToken: login.tempToken);
        final verify = await client.verify2faSetup('123456', setup.data!.secret,
            tempToken: login.tempToken);
        await settle();

        expect(setup.success, isTrue);
        expect(verify.success, isTrue);
        for (final path in ['/auth/2fa/setup', '/auth/2fa/verify-setup']) {
          final request = server.to(path).single;
          expect(FakeServer.bodyOf(request)!['tempToken'], 'enrol-1');
          expect(request.headers['Authorization'], 'Bearer enrol-1');
        }
        expect(FakeServer.bodyOf(server.to('/auth/2fa/verify-setup').single),
            containsPair('token', '123456'));
        expect(client.state.isAuthenticated, isTrue);
        expect(events.map((e) => e.type), [AuthEventType.loggedIn]);
        expect(server.to('/auth/refresh'), isEmpty);
      });

      test(
          'an enrolment that opens no session (node) leaves the state '
          'signed out, without refresh or logout', () async {
        final server = FakeServer((request) async {
          switch (request.url.path) {
            case '/auth/2fa/verify-setup':
              return jsonResp(200, {'success': true});
          }
          return jsonResp(401, {'error': 'Unauthorized'});
        });
        final client = mode.value(server);
        final events = recordEvents(client);

        final verify =
            await client.verify2faSetup('123456', 'S', tempToken: 'enrol-1');
        await settle();

        expect(verify.success, isTrue);
        expect(client.state.isAuthenticated, isFalse);
        expect(server.to('/auth/refresh'), isEmpty);
        expect(events, isEmpty);
      });

      test('an expired temp token is a failure, not an expired session',
          () async {
        final server = FakeServer((request) async => jsonResp(401, {
              'error': 'Invalid or expired temporary token',
              'code': 'INVALID_TEMP_TOKEN',
            }));
        final client = mode.value(server);
        final events = recordEvents(client);

        final setup = await client.setup2fa(tempToken: 'enrol-old');
        await settle();

        expect(setup.success, isFalse);
        expect(setup.errorCode, 'INVALID_TEMP_TOKEN');
        expect(server.to('/auth/refresh'), isEmpty);
        expect(events, isEmpty);
      });
    });
  }
}
