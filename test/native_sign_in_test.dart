// Native sign-in (U1c): a provider SDK's id token exchanged for a session at
// POST /oauth/{provider}/native (awesome-go-auth 0.22+, awesome-lambda-auth
// 0.5+), with the raw nonce whose SHA-256 the provider was given.
import 'package:http/http.dart' as http;
import 'package:test/test.dart';

import 'package:awesome_flutter_auth/src/auth_events.dart';
import 'package:awesome_flutter_auth/src/models/auth_result.dart';
import 'package:awesome_flutter_auth/src/native_sign_in.dart';

import 'support/fake_server.dart';

/// A provider SDK that records the nonce it was given and answers with
/// [credential], or throws [error].
class FakeProvider implements NativeIdentityProvider {
  FakeProvider(this.name, {this.credential, this.error});

  @override
  final String name;
  final NativeCredential? credential;
  final NativeSignInException? error;

  final List<String> hashedNonces = [];

  @override
  Future<NativeCredential> obtainCredential(
      {required String hashedNonce}) async {
    hashedNonces.add(hashedNonce);
    final failure = error;
    if (failure != null) throw failure;
    return credential!;
  }
}

/// A provider whose SDK throws something it does not translate.
class ThrowingProvider implements NativeIdentityProvider {
  @override
  String get name => 'apple';

  @override
  Future<NativeCredential> obtainCredential(
          {required String hashedNonce}) async =>
      throw Exception('bridge exploded');
}

/// An id token as an SDK would hand it over. The client never reads it: the
/// server verifies it, so a fixed unsigned string is enough here.
const _googleIdToken = 'eyJhbGciOiJSUzI1NiIsImtpZCI6InRlc3QifQ'
    '.eyJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLCJzdWIiOiIxIn0'
    '.c2lnbmF0dXJl';
const _appleIdToken = 'eyJhbGciOiJSUzI1NiIsImtpZCI6ImFwcGxlIn0'
    '.eyJpc3MiOiJodHRwczovL2FwcGxlaWQuYXBwbGUuY29tIiwic3ViIjoiMDAxIn0'
    '.c2lnbmF0dXJl';

const _nativePath = '/auth/oauth/google/native';

/// A realm that accepts [idToken] only with a raw nonce whose hash is
/// [expectedHashedNonce] (when set), like awesome-go-auth's native route, and
/// answers [onAccepted] (a session by default).
FakeServer nativeRealm({
  String idToken = _googleIdToken,
  String? Function()? expectedHashedNonce,
  Future<http.Response> Function()? onAccepted,
}) {
  return FakeServer((request) async {
    final path = request.url.path;
    if (path.startsWith('/auth/oauth/') && path.endsWith('/native')) {
      final body = FakeServer.bodyOf(request)!;
      if (body['idToken'] != idToken) {
        return jsonResp(401, {
          'error': 'Invalid or expired ID token',
          'code': 'OAUTH_ID_TOKEN_INVALID',
        });
      }
      final expected = expectedHashedNonce?.call();
      if (expected != null &&
          NativeSignInNonce.hash(body['nonce'] as String) != expected) {
        return jsonResp(401, {
          'error': 'ID token nonce does not match',
          'code': 'OAUTH_NONCE_MISMATCH',
        });
      }
      if (onAccepted != null) return onAccepted();
      return jsonResp(200, {
        'success': true,
        'accessToken': 'access-1',
        'refreshToken': 'refresh-1',
      });
    }
    if (path == '/auth/me') {
      final auth = request.headers['authorization'];
      final bearer = request.headers['x-auth-strategy'] == 'bearer';
      if (bearer && auth != 'Bearer access-1') {
        return jsonResp(401, {'error': 'No access token provided'});
      }
      return jsonResp(200, testUser);
    }
    if (path == '/auth/link-request') return jsonResp(200, {'success': true});
    return jsonResp(401, {'error': 'Unauthorized'});
  });
}

void main() {
  group('NativeSignInNonce', () {
    // FIPS 180-2 vectors and block-boundary lengths (55, 56, 64, 65 bytes),
    // which the web compilers must hash like the VM.
    const vectors = {
      '': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      'abc':
          'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
      'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq':
          '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
      'abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno'
              'ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu':
          'cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1',
      'nonce-è-日本-🙂':
          'ffd97bb4b5db36ffb5b67418f59c15e122ae371f386c8c3bb85a8eca83318231',
    };
    vectors.forEach((input, digest) {
      test('hash is the lowercase hex SHA-256 of ${input.length} chars', () {
        expect(NativeSignInNonce.hash(input), digest);
      });
    });

    const repeated = {
      55: '9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318',
      56: 'b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a',
      64: 'ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb',
      65: '635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0',
      1000: '41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3',
    };
    repeated.forEach((length, digest) {
      test('hash of $length bytes', () {
        expect(NativeSignInNonce.hash('a' * length), digest);
      });
    });

    test('generate: 43 base64url characters, hashed is the hash of raw', () {
      final nonce = NativeSignInNonce.generate();
      expect(nonce.raw, matches(RegExp(r'^[A-Za-z0-9_-]{43}$')));
      expect(nonce.hashed, NativeSignInNonce.hash(nonce.raw));
      expect(nonce.hashed, matches(RegExp(r'^[0-9a-f]{64}$')));
      expect(NativeSignInNonce.generate().raw, isNot(nonce.raw));
    });

    test('fromRaw keeps the raw value and hashes it', () {
      final nonce = NativeSignInNonce.fromRaw('abc');
      expect(nonce.raw, 'abc');
      expect(nonce.hashed, vectors['abc']);
    });

    test('toString leaves the raw nonce out', () {
      final nonce = NativeSignInNonce.generate();
      expect(nonce.toString(), isNot(contains(nonce.raw)));
      expect(nonce.toString(), contains(nonce.hashed));
    });
  });

  group('NativeCredential.toRequestBody', () {
    test('a Google credential: idToken and the raw nonce only', () {
      const credential = NativeCredential(idToken: _googleIdToken);
      expect(credential.toRequestBody('raw-nonce-0123456789'), {
        'idToken': _googleIdToken,
        'nonce': 'raw-nonce-0123456789',
      });
    });

    test('an Apple credential: code and trimmed name, empty values left out',
        () {
      const full = NativeCredential(
        idToken: _appleIdToken,
        authorizationCode: 'c0de',
        givenName: ' Ada ',
        familyName: 'Lovelace',
      );
      expect(full.toRequestBody('raw-nonce-0123456789'), {
        'idToken': _appleIdToken,
        'nonce': 'raw-nonce-0123456789',
        'authorizationCode': 'c0de',
        'givenName': 'Ada',
        'familyName': 'Lovelace',
      });
      const empty = NativeCredential(
        idToken: _appleIdToken,
        authorizationCode: '',
        givenName: '  ',
      );
      expect(empty.toRequestBody('raw-nonce-0123456789').keys,
          unorderedEquals(['idToken', 'nonce']));
    });

    test('toString leaves the token and the code out', () {
      const credential =
          NativeCredential(idToken: _appleIdToken, authorizationCode: 'c0de');
      expect(credential.toString(), isNot(contains(_appleIdToken)));
      expect(credential.toString(), isNot(contains('c0de')));
    });
  });

  for (final mode in clientModes.entries) {
    group('exchangeNativeCredential (${mode.key})', () {
      test('a valid id token opens the session', () async {
        final server = nativeRealm();
        final client = mode.value(server);
        final events = recordEvents(client);

        final result = await client.exchangeNativeCredential(
          'google',
          const NativeCredential(idToken: _googleIdToken),
          rawNonce: 'raw-nonce-0123456789',
        );
        await settle();

        expect(result.step, NativeSignInStep.signedIn);
        expect(result.success, isTrue);
        expect(result.provider, 'google');
        expect(result.data?.email, 'test@example.com');
        expect(client.state.isAuthenticated, isTrue);
        expect(events.map((e) => e.type), [AuthEventType.loggedIn]);

        final sent = server.to(_nativePath).single;
        expect(sent.method, 'POST');
        expect(FakeServer.bodyOf(sent), {
          'idToken': _googleIdToken,
          'nonce': 'raw-nonce-0123456789',
        });
        expect(sent.headers['x-auth-strategy'],
            mode.key == 'native' ? 'bearer' : isNull);
        expect(server.to('/auth/me'), hasLength(1));
      });

      test('the 2FA challenge: no session, no /me, no event', () async {
        final server = nativeRealm(
          onAccepted: () async => jsonResp(200, {
            'requiresTwoFactor': true,
            'tempToken': 'temp-1',
            'available2faMethods': ['totp', 'sms', 7],
          }),
        );
        final client = mode.value(server);
        final events = recordEvents(client);

        final result = await client.exchangeNativeCredential(
          'google',
          const NativeCredential(idToken: _googleIdToken),
          rawNonce: 'raw-nonce-0123456789',
        );
        await settle();

        expect(result.step, NativeSignInStep.twoFactorRequired);
        expect(result.success, isTrue);
        expect(result.tempToken, 'temp-1');
        expect(result.availableMethods, ['totp', 'sms']);
        expect(result.requires2FASetup, isFalse);
        expect(server.to('/auth/me'), isEmpty);
        expect(events, isEmpty);
      });

      test('the forced enrolment (403 2FA_SETUP_REQUIRED) is not an error',
          () async {
        final server = nativeRealm(
          onAccepted: () async => jsonResp(403, {
            'error': 'Two-factor authentication setup is required',
            'code': '2FA_SETUP_REQUIRED',
            'requires2FASetup': true,
            'tempToken': 'temp-setup',
          }),
        );
        final client = mode.value(server);
        final events = recordEvents(client);

        final result = await client.exchangeNativeCredential(
          'google',
          const NativeCredential(idToken: _googleIdToken),
          rawNonce: 'raw-nonce-0123456789',
        );
        await settle();

        expect(result.step, NativeSignInStep.twoFactorRequired);
        expect(result.requires2FASetup, isTrue);
        expect(result.tempToken, 'temp-setup');
        expect(server.to('/auth/refresh'), isEmpty);
        expect(events, isEmpty);
      });

      test('409 OAUTH_ACCOUNT_CONFLICT is the typed conflict', () async {
        final server = nativeRealm(
          onAccepted: () async => jsonResp(409, {
            'error': 'An account with this email already exists',
            'code': 'OAUTH_ACCOUNT_CONFLICT',
            'provider': 'google',
            'email': 'holder@example.com',
          }),
        );
        final client = mode.value(server);
        final events = recordEvents(client);

        final result = await client.exchangeNativeCredential(
          'google',
          const NativeCredential(idToken: _googleIdToken),
          rawNonce: 'raw-nonce-0123456789',
        );
        await settle();

        expect(result.step, NativeSignInStep.accountConflict);
        expect(result.success, isFalse);
        expect(result.provider, 'google');
        expect(result.email, 'holder@example.com');
        expect(result.errorCode, 'OAUTH_ACCOUNT_CONFLICT');
        expect(result.statusCode, 409);
        expect(server.to('/auth/refresh'), isEmpty);
        expect(events, isEmpty);
        expect(client.state.isAuthenticated, isFalse);
      });

      const refusals = {
        'OAUTH_ID_TOKEN_INVALID': 401,
        'OAUTH_NONCE_MISMATCH': 401,
        'OAUTH_ID_TOKEN_REPLAYED': 401,
        'OAUTH_PROVIDER_UNAVAILABLE': 503,
        'OAUTH_NOT_CONFIGURED': 404,
        'CSRF_INVALID': 403,
      };
      refusals.forEach((code, status) {
        test('$status $code: failed, no refresh, no logout', () async {
          final server = nativeRealm(
            onAccepted: () async =>
                jsonResp(status, {'error': 'refused', 'code': code}),
          );
          final client = mode.value(server);
          final events = recordEvents(client);

          final result = await client.exchangeNativeCredential(
            'google',
            const NativeCredential(idToken: _googleIdToken),
            rawNonce: 'raw-nonce-0123456789',
          );
          await settle();

          expect(result.step, NativeSignInStep.failed);
          expect(result.success, isFalse);
          expect(result.errorCode, code);
          expect(result.statusCode, status);
          expect(result.error, 'refused');
          expect(server.to('/auth/refresh'), isEmpty);
          expect(server.to('/auth/me'), isEmpty);
          expect(events, isEmpty);
        });
      });

      test('the provider name is one path segment', () async {
        final server = FakeServer((request) async => jsonResp(404, {}));
        final client = mode.value(server);

        await client.exchangeNativeCredential(
          'my provider/x',
          const NativeCredential(idToken: _googleIdToken),
          rawNonce: 'raw-nonce-0123456789',
        );

        expect(server.requests.single.url.pathSegments,
            ['auth', 'oauth', 'my provider/x', 'native']);
      });

      test('an empty provider name sends nothing', () async {
        final server = nativeRealm();
        final client = mode.value(server);

        final result = await client.exchangeNativeCredential(
          '',
          const NativeCredential(idToken: _googleIdToken),
          rawNonce: 'raw-nonce-0123456789',
        );

        expect(result.step, NativeSignInStep.failed);
        expect(server.requests, isEmpty);
      });
    });

    group('signInWithNativeProvider (${mode.key})', () {
      test('Google: the provider gets the hash, the server the raw nonce',
          () async {
        final google = FakeProvider('google',
            credential: const NativeCredential(idToken: _googleIdToken));
        final server = nativeRealm(
            expectedHashedNonce: () => google.hashedNonces.single);
        final client = mode.value(server);

        final result = await client.signInWithNativeProvider(google);

        expect(result.step, NativeSignInStep.signedIn);
        expect(result.provider, 'google');
        final body = FakeServer.bodyOf(server.to(_nativePath).single)!;
        expect(body['nonce'], matches(RegExp(r'^[A-Za-z0-9_-]{43}$')));
        expect(NativeSignInNonce.hash(body['nonce'] as String),
            google.hashedNonces.single);
        expect(body['nonce'], isNot(google.hashedNonces.single));
      });

      test('Apple: the code and the name reach the server', () async {
        final apple = FakeProvider('apple',
            credential: const NativeCredential(
              idToken: _appleIdToken,
              authorizationCode: 'c0de',
              givenName: 'Ada',
              familyName: 'Lovelace',
            ));
        final server = nativeRealm(
            idToken: _appleIdToken,
            expectedHashedNonce: () => apple.hashedNonces.single);
        final client = mode.value(server);

        final result = await client.signInWithNativeProvider(apple);

        expect(result.step, NativeSignInStep.signedIn);
        expect(result.provider, 'apple');
        final sent = server.to('/auth/oauth/apple/native').single;
        final body = FakeServer.bodyOf(sent)!;
        expect(body['authorizationCode'], 'c0de');
        expect(body['givenName'], 'Ada');
        expect(body['familyName'], 'Lovelace');
      });

      test('a nonce passed in is the one used', () async {
        final google = FakeProvider('google',
            credential: const NativeCredential(idToken: _googleIdToken));
        final server = nativeRealm();
        final client = mode.value(server);
        final nonce = NativeSignInNonce.fromRaw('raw-nonce-0123456789');

        await client.signInWithNativeProvider(google, nonce: nonce);

        expect(google.hashedNonces, [nonce.hashed]);
        expect(FakeServer.bodyOf(server.to(_nativePath).single)!['nonce'],
            'raw-nonce-0123456789');
      });

      test('cancelled: a typed result, nothing sent', () async {
        final google = FakeProvider('google',
            error: const NativeSignInException.cancelled());
        final server = nativeRealm();
        final client = mode.value(server);
        final events = recordEvents(client);

        final result = await client.signInWithNativeProvider(google);
        await settle();

        expect(result, isA<NativeSignInResult>());
        expect(result.step, NativeSignInStep.cancelled);
        expect(result.success, isFalse);
        expect(result.provider, 'google');
        expect(result.errorCode, 'NATIVE_SIGN_IN_CANCELLED');
        expect(server.requests, isEmpty);
        expect(events, isEmpty);
      });

      test('unavailable: a typed result, nothing sent', () async {
        final apple = FakeProvider('apple',
            error: const NativeSignInException.unavailable(
                'Sign in with Apple is not available on Android'));
        final server = nativeRealm();
        final client = mode.value(server);

        final result = await client.signInWithNativeProvider(apple);

        expect(result.step, NativeSignInStep.unavailable);
        expect(result.errorCode, 'NATIVE_SIGN_IN_UNAVAILABLE');
        expect(result.error, contains('Android'));
        expect(server.requests, isEmpty);
      });

      test('an SDK failure keeps its code, nothing sent', () async {
        final google = FakeProvider('google',
            error: const NativeSignInException.failed('misconfigured',
                code: 'google_sign_in.clientConfigurationError'));
        final server = nativeRealm();
        final client = mode.value(server);

        final result = await client.signInWithNativeProvider(google);

        expect(result.step, NativeSignInStep.failed);
        expect(result.errorCode, 'google_sign_in.clientConfigurationError');
        expect(server.requests, isEmpty);
      });

      test('an untranslated SDK error is a failure, nothing sent', () async {
        final server = nativeRealm();
        final client = mode.value(server);

        final result =
            await client.signInWithNativeProvider(ThrowingProvider());

        expect(result.step, NativeSignInStep.failed);
        expect(result.errorCode, 'NATIVE_SIGN_IN_ERROR');
        expect(result.error, contains('bridge exploded'));
        expect(server.requests, isEmpty);
      });

      test('an empty id token is not sent', () async {
        final google = FakeProvider('google',
            credential: const NativeCredential(idToken: ''));
        final server = nativeRealm();
        final client = mode.value(server);

        final result = await client.signInWithNativeProvider(google);

        expect(result.step, NativeSignInStep.failed);
        expect(result.errorCode, 'ID_TOKEN_MISSING');
        expect(server.requests, isEmpty);
      });
    });
  }

  group('account conflict after a native sign-in: /link-request CSRF', () {
    /// awesome-go-auth's CSRF check on POST /link-request: without a bearer
    /// token, the X-CSRF-Token header must equal the csrf cookie, read as
    /// go-auth's CookieValue does (`__Host-` > `__Secure-` > bare name).
    ///
    /// [edge]: a CDN in front of the realm that forwards only the realm's own
    /// `__Host-` cookies (a bare cookie never reaches the origin).
    /// [bareOnly]: a server that reads only the bare `csrf-token` name.
    FakeServer conflictRealm({bool edge = false, bool bareOnly = false}) =>
        FakeServer((request) async {
          switch (request.url.path) {
            case _nativePath:
              return jsonResp(409, {
                'error': 'An account with this email already exists',
                'code': 'OAUTH_ACCOUNT_CONFLICT',
                'provider': 'google',
                'email': 'holder@example.com',
              });
            case '/auth/link-request':
              final authorization = request.headers['authorization'] ?? '';
              if (!authorization.startsWith('Bearer ')) {
                final cookies = <String, String>{};
                for (final part in (request.headers['cookie'] ?? '').split(';')) {
                  final eq = part.indexOf('=');
                  if (eq <= 0) continue;
                  cookies[part.substring(0, eq).trim()] =
                      part.substring(eq + 1).trim();
                }
                if (edge) {
                  cookies.removeWhere((name, _) => !const {
                        '__Host-accessToken',
                        '__Host-refreshToken',
                        '__Host-csrf-token',
                      }.contains(name));
                }
                final token = bareOnly
                    ? cookies['csrf-token']
                    : cookies['__Host-csrf-token'] ??
                        cookies['__Secure-csrf-token'] ??
                        cookies['csrf-token'];
                final header = request.headers['x-csrf-token'];
                if (token == null || header == null || header != token) {
                  return jsonResp(403, {
                    'error': 'CSRF token missing or invalid',
                    'code': 'CSRF_INVALID',
                  });
                }
              }
              return jsonResp(200, {'success': true});
          }
          return jsonResp(401, {'error': 'Unauthorized'});
        });

    test('native: the conflict is followed by a link request that passes',
        () async {
      final server = conflictRealm();
      final client = clientModes['native']!(server);

      final result = await client.exchangeNativeCredential(
        'google',
        const NativeCredential(idToken: _googleIdToken),
        rawNonce: 'raw-nonce-0123456789',
      );
      expect(result.step, NativeSignInStep.accountConflict);

      final link = await client.requestConflictLinkingEmail(
          result.email!, result.provider);

      expect(link.success, isTrue, reason: '${link.errorCode}');
      final sent = server.to('/auth/link-request').single;
      expect(sent.headers['x-csrf-token'], matches(RegExp(r'^[0-9a-f]{64}$')));
      expect(FakeServer.bodyOf(sent),
          {'email': 'holder@example.com', 'provider': 'google'});
      expect(server.to('/auth/refresh'), isEmpty);
    });

    test(
        'native behind an edge that forwards only __Host- cookies: '
        'the link request passes', () async {
      final server = conflictRealm(edge: true);
      final client = clientModes['native']!(server);

      final link =
          await client.requestConflictLinkingEmail('holder@example.com', 'google');

      expect(link.success, isTrue, reason: '${link.errorCode}');
      final sent = server.to('/auth/link-request').single;
      final token = sent.headers['x-csrf-token']!;
      expect(token, matches(RegExp(r'^[0-9a-f]{64}$')));
      expect(sent.headers['cookie'],
          '__Host-csrf-token=$token; csrf-token=$token');
    });

    test('native against a server that reads only the bare csrf-token name',
        () async {
      final server = conflictRealm(bareOnly: true);
      final client = clientModes['native']!(server);

      final link =
          await client.requestConflictLinkingEmail('holder@example.com', 'google');

      expect(link.success, isTrue, reason: '${link.errorCode}');
    });

    test('native: each link request gets a fresh pair', () async {
      final server = conflictRealm();
      final client = clientModes['native']!(server);

      await client.requestConflictLinkingEmail('holder@example.com', 'google');
      await client.requestLinkingEmail('holder@example.com', 'google');

      final tokens =
          server.to('/auth/link-request').map((r) => r.headers['x-csrf-token']);
      expect(tokens.toSet(), hasLength(2));
    });

    test('cookie mode: the client sets no Cookie header (the browser does)',
        () async {
      final server = FakeServer((request) async => jsonResp(200, {}));
      final client = clientModes['cookie']!(server);

      await client.requestConflictLinkingEmail('holder@example.com', 'google');

      final sent = server.to('/auth/link-request').single;
      expect(sent.headers['cookie'], isNull);
    });

    test('native with a session: the bearer token, no CSRF pair', () async {
      final server = nativeRealm();
      final client = clientModes['native']!(server);
      await client.exchangeNativeCredential(
        'google',
        const NativeCredential(idToken: _googleIdToken),
        rawNonce: 'raw-nonce-0123456789',
      );

      await client.requestLinkingEmail('test@example.com', 'apple');

      final sent = server.to('/auth/link-request').single;
      expect(sent.headers['authorization'], 'Bearer access-1');
      expect(sent.headers['cookie'], isNull);
      expect(sent.headers['x-csrf-token'], isNull);
    });
  });
}
