// Sign in with Apple through its faked platform channel: the method channel
// sign_in_with_apple talks to on iOS and macOS answers here as the native
// ASAuthorizationController bridge would.
import 'package:awesome_flutter_auth/awesome_flutter_auth.dart';
import 'package:awesome_flutter_auth_native_signin/awesome_flutter_auth_native_signin.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_realm.dart';

const _channel = MethodChannel('com.aboutyou.dart_packages.sign_in_with_apple');

/// The native side of the plugin: records the requests and answers with an
/// Apple id token minted for the request's nonce, or with [errorCode].
class FakeAppleChannel {
  final List<MethodCall> calls = [];
  String? errorCode;
  bool returnNoToken = false;
  bool firstAuthorization = true;

  Future<Object?> handle(MethodCall call) async {
    calls.add(call);
    if (call.method != 'performAuthorizationRequest') return null;
    final failure = errorCode;
    if (failure != null) {
      throw PlatformException(code: failure, message: 'The user canceled.');
    }
    final request = (call.arguments as List<Object?>).single as Map;
    return <String, Object?>{
      'type': 'appleid',
      'userIdentifier': '001.apple',
      'authorizationCode': 'c0de-apple',
      'identityToken': returnNoToken
          ? null
          : fakeIdToken(
              iss: 'https://appleid.apple.com',
              aud: 'com.example.capsule',
              sub: '001.apple',
              nonce: request['nonce'] as String,
              email: 'x7@privaterelay.appleid.com',
            ),
      if (firstAuthorization) 'givenName': 'Ada',
      if (firstAuthorization) 'familyName': 'Lovelace',
      if (firstAuthorization) 'email': 'x7@privaterelay.appleid.com',
    };
  }

  /// The request maps sent to the channel.
  List<Map<Object?, Object?>> get requests => calls
      .where((c) => c.method == 'performAuthorizationRequest')
      .map((c) => (c.arguments as List<Object?>).single as Map<Object?, Object?>)
      .toList();
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late FakeAppleChannel apple;

  setUp(() {
    apple = FakeAppleChannel();
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(_channel, apple.handle);
    debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(_channel, null);
    debugDefaultTargetPlatformOverride = null;
  });

  group('AppleIdentityProvider on iOS', () {
    test('the Apple credential is exchanged for a session', () async {
      final realm = FakeRealm();
      final auth = realm.authClient();
      final events = <AuthEvent>[];
      auth.events.listen(events.add);

      final result =
          await auth.signInWithNativeProvider(AppleIdentityProvider());
      await Future<void>.delayed(Duration.zero);

      expect(result.step, NativeSignInStep.signedIn, reason: '$result');
      expect(result.success, isTrue);
      expect(result.provider, 'apple');
      expect(result.data?.email, 'x7@privaterelay.appleid.com');
      expect(auth.state.isAuthenticated, isTrue);
      expect(events.map((e) => e.type), [AuthEventType.loggedIn]);

      // The channel got the hash and both scopes; the server the raw nonce,
      // the authorization code and the first-authorization name.
      final request = apple.requests.single;
      expect(request['type'], 'appleid');
      expect(request['scopes'], ['email', 'fullName']);
      final hashed = request['nonce'] as String;
      expect(hashed, matches(RegExp(r'^[0-9a-f]{64}$')));
      final body = realm.nativeBodies.single;
      expect(NativeSignInNonce.hash(body['nonce'] as String), hashed);
      expect(body['authorizationCode'], 'c0de-apple');
      expect(body['givenName'], 'Ada');
      expect(body['familyName'], 'Lovelace');
      expect(realm.requests.first.url.path, '/auth/oauth/apple/native');
      expect(realm.requests.first.headers['x-auth-strategy'], 'bearer');
    });

    test('a later authorization carries no name', () async {
      apple.firstAuthorization = false;
      final realm = FakeRealm();

      final result = await realm
          .authClient()
          .signInWithNativeProvider(AppleIdentityProvider());

      expect(result.step, NativeSignInStep.signedIn, reason: '$result');
      expect(realm.nativeBodies.single.keys,
          unorderedEquals(['idToken', 'nonce', 'authorizationCode']));
    });

    test('cancellation is a typed result and nothing reaches the server',
        () async {
      apple.errorCode = 'authorization-error/canceled';
      final realm = FakeRealm();
      final auth = realm.authClient();

      final result =
          await auth.signInWithNativeProvider(AppleIdentityProvider());

      expect(result, isA<NativeSignInResult>());
      expect(result.step, NativeSignInStep.cancelled);
      expect(result.success, isFalse);
      expect(result.provider, 'apple');
      expect(result.errorCode, 'NATIVE_SIGN_IN_CANCELLED');
      expect(apple.requests, hasLength(1));
      expect(realm.requests, isEmpty);
      expect(auth.state.isAuthenticated, isFalse);
    });

    test('an authorization failure keeps its code', () async {
      apple.errorCode = 'authorization-error/failed';
      final realm = FakeRealm();

      final result = await realm
          .authClient()
          .signInWithNativeProvider(AppleIdentityProvider());

      expect(result.step, NativeSignInStep.failed);
      expect(result.errorCode, 'sign_in_with_apple.failed');
      expect(realm.requests, isEmpty);
    });

    test('a device without Sign in with Apple is unavailable', () async {
      apple.errorCode = 'not-supported';
      final realm = FakeRealm();

      final result = await realm
          .authClient()
          .signInWithNativeProvider(AppleIdentityProvider());

      expect(result.step, NativeSignInStep.unavailable);
      expect(realm.requests, isEmpty);
    });

    test('no identity token is not sent', () async {
      apple.returnNoToken = true;
      final realm = FakeRealm();

      final result = await realm
          .authClient()
          .signInWithNativeProvider(AppleIdentityProvider());

      expect(result.step, NativeSignInStep.failed);
      expect(result.errorCode, 'ID_TOKEN_MISSING');
      expect(realm.requests, isEmpty);
    });

    test('the same token twice is refused as replayed', () async {
      final realm = FakeRealm();
      final auth = realm.authClient();
      // An app that re-sends the credential instead of asking Apple again.
      final nonce = NativeSignInNonce.generate();
      final credential = await AppleIdentityProvider()
          .obtainCredential(hashedNonce: nonce.hashed);

      final first = await auth.exchangeNativeCredential('apple', credential,
          rawNonce: nonce.raw);
      final second = await auth.exchangeNativeCredential('apple', credential,
          rawNonce: nonce.raw);

      expect(first.step, NativeSignInStep.signedIn, reason: '$first');
      expect(second.step, NativeSignInStep.failed);
      expect(second.errorCode, 'OAUTH_ID_TOKEN_REPLAYED');
    });
  });

  group('AppleIdentityProvider elsewhere', () {
    test('macOS uses the native sheet too', () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.macOS;
      final realm = FakeRealm();

      final result = await realm
          .authClient()
          .signInWithNativeProvider(AppleIdentityProvider());

      expect(result.step, NativeSignInStep.signedIn, reason: '$result');
    });

    for (final platform in [
      TargetPlatform.android,
      TargetPlatform.linux,
      TargetPlatform.windows,
    ]) {
      test('${platform.name}: unavailable, the channel is not called',
          () async {
        debugDefaultTargetPlatformOverride = platform;
        final provider = AppleIdentityProvider();
        final realm = FakeRealm();

        expect(provider.isSupportedHere, isFalse);
        final result =
            await realm.authClient().signInWithNativeProvider(provider);

        expect(result.step, NativeSignInStep.unavailable);
        expect(result.error, contains(platform.name));
        expect(apple.calls, isEmpty);
        expect(realm.requests, isEmpty);
      });
    }
  });
}
