// Google Sign-In through a faked platform: GoogleSignInPlatform is the seam
// google_sign_in 7's Android (Credential Manager), iOS (GIDSignIn) and web
// (GIS) implementations plug into, so a fake there stands for the device.
import 'dart:async';

import 'package:awesome_flutter_auth/awesome_flutter_auth.dart';
import 'package:awesome_flutter_auth_native_signin/awesome_flutter_auth_native_signin.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:google_sign_in_platform_interface/google_sign_in_platform_interface.dart';
import 'package:http/http.dart' as http;

import 'support/fake_realm.dart';

/// The Google platform of a device: it mints an id token for the nonce of
/// the last [init], or fails with [error].
class FakeGooglePlatform extends GoogleSignInPlatform {
  FakeGooglePlatform({this.interactive = true, this.audience});

  /// `false` is the web, where only Google's button signs in.
  final bool interactive;

  /// The token's `aud`; the server client id by default.
  final String? audience;

  final List<InitParameters> inits = [];
  int authenticateCalls = 0;
  GoogleSignInException? error;
  bool returnNoToken = false;

  final StreamController<AuthenticationEvent> buttonEvents =
      StreamController<AuthenticationEvent>.broadcast();

  static const user = GoogleSignInUserData(
    email: 'ada@example.com',
    id: '1001',
    displayName: 'Ada',
  );

  AuthenticationTokenData _tokenFor(InitParameters params) =>
      AuthenticationTokenData(
        idToken: returnNoToken
            ? null
            : fakeIdToken(
                iss: 'https://accounts.google.com',
                aud: audience ?? params.serverClientId ?? params.clientId ?? '',
                sub: '1001',
                nonce: params.nonce ?? '',
                email: 'ada@example.com',
              ),
      );

  /// Web: the person used Google's button.
  void pressButton() => buttonEvents.add(AuthenticationEventSignIn(
        user: user,
        authenticationTokens: _tokenFor(inits.last),
      ));

  @override
  Future<void> init(InitParameters params) async => inits.add(params);

  @override
  Future<AuthenticationResults?>? attemptLightweightAuthentication(
          AttemptLightweightAuthenticationParameters params) =>
      null;

  @override
  bool supportsAuthenticate() => interactive;

  @override
  Future<AuthenticationResults> authenticate(
      AuthenticateParameters params) async {
    authenticateCalls++;
    final failure = error;
    if (failure != null) throw failure;
    return AuthenticationResults(
      user: user,
      authenticationTokens: _tokenFor(inits.last),
    );
  }

  @override
  bool authorizationRequiresUserInteraction() => false;

  @override
  Future<ClientAuthorizationTokenData?> clientAuthorizationTokensForScopes(
          ClientAuthorizationTokensForScopesParameters params) async =>
      null;

  @override
  Future<ServerAuthorizationTokenData?> serverAuthorizationTokensForScopes(
          ServerAuthorizationTokensForScopesParameters params) async =>
      null;

  @override
  Future<void> signOut(SignOutParams params) async {}

  @override
  Future<void> disconnect(DisconnectParams params) async {}

  @override
  Stream<AuthenticationEvent>? get authenticationEvents =>
      interactive ? null : buttonEvents.stream;
}

const _webClientId = 'web-client.apps.example';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('GoogleIdentityProvider on Android and iOS', () {
    test('the Google credential is exchanged for a session', () async {
      final platform = FakeGooglePlatform();
      GoogleSignInPlatform.instance = platform;
      final realm = FakeRealm();
      final auth = realm.authClient();
      final events = <AuthEvent>[];
      auth.events.listen(events.add);

      final result = await auth.signInWithNativeProvider(
          GoogleIdentityProvider(serverClientId: _webClientId));
      await Future<void>.delayed(Duration.zero);

      expect(result.step, NativeSignInStep.signedIn, reason: '$result');
      expect(result.success, isTrue);
      expect(result.provider, 'google');
      expect(result.data?.email, 'ada@example.com');
      expect(auth.state.isAuthenticated, isTrue);
      expect(events.map((e) => e.type), [AuthEventType.loggedIn]);

      // The platform got the hash, the server the raw nonce.
      final init = platform.inits.single;
      expect(init.serverClientId, _webClientId);
      expect(init.nonce, matches(RegExp(r'^[0-9a-f]{64}$')));
      final body = realm.nativeBodies.single;
      expect(NativeSignInNonce.hash(body['nonce'] as String), init.nonce);
      expect(body.keys, unorderedEquals(['idToken', 'nonce']));
      // Bearer delivery on native.
      final sent = realm.requests.first;
      expect(sent.url.path, '/auth/oauth/google/native');
      expect(sent.headers['x-auth-strategy'], 'bearer');
    });

    test('every attempt gets its own nonce', () async {
      final platform = FakeGooglePlatform();
      final realm = FakeRealm();
      final auth = realm.authClient();
      final google = GoogleIdentityProvider(
          serverClientId: _webClientId, platform: platform);

      await auth.signInWithNativeProvider(google);
      await auth.logout();
      final second = await auth.signInWithNativeProvider(google);

      expect(second.step, NativeSignInStep.signedIn, reason: '$second');
      expect(platform.inits, hasLength(2));
      expect(platform.inits[0].nonce, isNot(platform.inits[1].nonce));
      final bodies = realm.nativeBodies;
      expect(bodies[0]['nonce'], isNot(bodies[1]['nonce']));
    });

    test('cancellation is a typed result and nothing reaches the server',
        () async {
      final platform = FakeGooglePlatform()
        ..error = const GoogleSignInException(
            code: GoogleSignInExceptionCode.canceled,
            description: 'The user closed the sheet');
      final realm = FakeRealm();
      final auth = realm.authClient();

      final result = await auth.signInWithNativeProvider(
          GoogleIdentityProvider(
              serverClientId: _webClientId, platform: platform));

      expect(result, isA<NativeSignInResult>());
      expect(result.step, NativeSignInStep.cancelled);
      expect(result.success, isFalse);
      expect(result.provider, 'google');
      expect(result.errorCode, 'NATIVE_SIGN_IN_CANCELLED');
      expect(result.error, 'The user closed the sheet');
      expect(realm.requests, isEmpty);
      expect(auth.state.isAuthenticated, isFalse);
    });

    test('no UI available is unavailable', () async {
      final platform = FakeGooglePlatform()
        ..error = const GoogleSignInException(
            code: GoogleSignInExceptionCode.uiUnavailable);
      final realm = FakeRealm();

      final result = await realm.authClient().signInWithNativeProvider(
          GoogleIdentityProvider(platform: platform));

      expect(result.step, NativeSignInStep.unavailable);
      expect(result.errorCode, 'google_sign_in.uiUnavailable');
      expect(realm.requests, isEmpty);
    });

    test('a configuration error fails with its code', () async {
      final platform = FakeGooglePlatform()
        ..error = const GoogleSignInException(
            code: GoogleSignInExceptionCode.clientConfigurationError,
            description: 'serverClientId must be provided on Android');
      final realm = FakeRealm();

      final result = await realm.authClient().signInWithNativeProvider(
          GoogleIdentityProvider(platform: platform));

      expect(result.step, NativeSignInStep.failed);
      expect(result.errorCode, 'google_sign_in.clientConfigurationError');
      expect(result.error, contains('serverClientId'));
      expect(realm.requests, isEmpty);
    });

    test('no id token from the platform is not sent', () async {
      final platform = FakeGooglePlatform()..returnNoToken = true;
      final realm = FakeRealm();

      final result = await realm.authClient().signInWithNativeProvider(
          GoogleIdentityProvider(platform: platform));

      expect(result.step, NativeSignInStep.failed);
      expect(result.errorCode, 'ID_TOKEN_MISSING');
      expect(realm.requests, isEmpty);
    });

    test('a token for another audience is refused by the server', () async {
      final platform = FakeGooglePlatform(audience: 'someone-else');
      final realm = FakeRealm();

      final result = await realm.authClient().signInWithNativeProvider(
          GoogleIdentityProvider(
              serverClientId: _webClientId, platform: platform));

      expect(result.step, NativeSignInStep.failed);
      expect(result.errorCode, 'OAUTH_ID_TOKEN_INVALID');
      expect(result.statusCode, 401);
      expect(realm.requests.where((r) => r.url.path == '/auth/refresh'),
          isEmpty);
    });

    test('the 2FA challenge and the account conflict are typed', () async {
      final challenge = FakeRealm(
        onAccepted: (provider, claims) => http.Response(
          '{"requiresTwoFactor":true,"tempToken":"temp-g",'
          '"available2faMethods":["totp"]}',
          200,
          headers: {'content-type': 'application/json'},
        ),
      );
      final twoFactor = await challenge.authClient().signInWithNativeProvider(
          GoogleIdentityProvider(
              serverClientId: _webClientId, platform: FakeGooglePlatform()));
      expect(twoFactor.step, NativeSignInStep.twoFactorRequired);
      expect(twoFactor.tempToken, 'temp-g');
      expect(twoFactor.availableMethods, ['totp']);

      final conflict = FakeRealm(
        onAccepted: (provider, claims) => http.Response(
          '{"error":"An account with this email already exists",'
          '"code":"OAUTH_ACCOUNT_CONFLICT","provider":"google",'
          '"email":"ada@example.com"}',
          409,
          headers: {'content-type': 'application/json'},
        ),
      );
      final conflicted = await conflict.authClient().signInWithNativeProvider(
          GoogleIdentityProvider(
              serverClientId: _webClientId, platform: FakeGooglePlatform()));
      expect(conflicted.step, NativeSignInStep.accountConflict);
      expect(conflicted.email, 'ada@example.com');
      expect(conflicted.provider, 'google');
    });
  });

  group('GoogleIdentityProvider on the web (button)', () {
    test('obtainCredential is unavailable: the button is required', () async {
      final platform = FakeGooglePlatform(interactive: false);
      final realm = FakeRealm();
      final google = GoogleIdentityProvider(platform: platform);

      expect(google.supportsInteractiveSignIn, isFalse);
      final result = await realm.authClient().signInWithNativeProvider(google);

      expect(result.step, NativeSignInStep.unavailable);
      expect(result.errorCode, 'GOOGLE_BUTTON_REQUIRED');
      expect(platform.authenticateCalls, 0);
      expect(realm.requests, isEmpty);
    });

    test('a button sign-in is exchanged with the page nonce', () async {
      final platform = FakeGooglePlatform(interactive: false);
      final realm = FakeRealm();
      final auth = realm.authClient();
      final google = GoogleIdentityProvider(
          clientId: _webClientId, platform: platform);
      final nonce = NativeSignInNonce.generate();

      await google.initializeForButton(nonce);
      final credential = google.buttonCredentials.first;
      platform.pressButton();
      final result = await auth.exchangeNativeCredential(
          google.name, await credential,
          rawNonce: nonce.raw);

      expect(platform.inits.single.nonce, nonce.hashed);
      expect(platform.inits.single.clientId, _webClientId);
      expect(result.step, NativeSignInStep.signedIn, reason: '$result');
      expect(realm.nativeBodies.single['nonce'], nonce.raw);
    });

    test('a failed button sign-in is a NativeSignInException error event',
        () async {
      final platform = FakeGooglePlatform(interactive: false);
      final google = GoogleIdentityProvider(platform: platform);
      await google.initializeForButton(NativeSignInNonce.generate());

      final next = google.buttonCredentials.first;
      platform.buttonEvents.add(const AuthenticationEventException(
          GoogleSignInException(code: GoogleSignInExceptionCode.canceled)));

      await expectLater(
        next,
        throwsA(isA<NativeSignInException>().having(
            (e) => e.kind, 'kind', NativeSignInFailureKind.cancelled)),
      );
    });
  });
}
