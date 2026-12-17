import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pinenacl/tweetnacl.dart' show TweetNaClExt;

/// The nonce of one native sign-in (`POST $apiPrefix/oauth/{provider}/native`).
///
/// The app keeps [raw] to itself and gives the provider's SDK only [hashed]
/// (Google Sign-In's `nonce`, Sign in with Apple's `nonce`). The provider
/// writes [hashed] into the id token's `nonce` claim, and the server accepts
/// the token only together with [raw]: a token that leaks without it (from a
/// log, a crash report, another backend of the same client id) cannot be
/// exchanged for a session. This is the shape awesome-go-auth 0.22+ and
/// awesome-lambda-auth 0.5+ check, and the one Sign in with Apple documents.
class NativeSignInNonce {
  /// The value sent to the server, never to the provider.
  final String raw;

  /// The lowercase hex SHA-256 of the UTF-8 bytes of [raw]: what the provider
  /// is given and what the id token's `nonce` claim must hold.
  final String hashed;

  const NativeSignInNonce._(this.raw, this.hashed);

  /// A fresh nonce: 32 random bytes from [Random.secure] (or [random], for
  /// tests), base64url without padding (43 characters).
  factory NativeSignInNonce.generate({Random? random}) {
    final source = random ?? Random.secure();
    final bytes = Uint8List(32);
    for (var i = 0; i < bytes.length; i++) {
      bytes[i] = source.nextInt(256);
    }
    final raw = base64Url.encode(bytes).replaceAll('=', '');
    return NativeSignInNonce._(raw, hash(raw));
  }

  /// A nonce built from a raw value the app already holds.
  ///
  /// The servers accept a raw nonce of 16 to 512 characters.
  factory NativeSignInNonce.fromRaw(String raw) =>
      NativeSignInNonce._(raw, hash(raw));

  /// The lowercase hex SHA-256 of the UTF-8 bytes of [raw].
  static String hash(String raw) {
    final digest = Uint8List(32);
    TweetNaClExt.crypto_hash_sha256(
        digest, Uint8List.fromList(utf8.encode(raw)));
    final out = StringBuffer();
    for (final byte in digest) {
      out.write(byte.toRadixString(16).padLeft(2, '0'));
    }
    return out.toString();
  }

  /// Leaves [raw] out, so a logged nonce cannot be paired with its token.
  @override
  String toString() => 'NativeSignInNonce(hashed: $hashed)';
}

/// What a provider's SDK handed the app after the person signed in: the
/// OpenID Connect id token and, for Sign in with Apple, what comes beside it.
class NativeCredential {
  /// The provider's id token, as its SDK returned it.
  final String idToken;

  /// The single-use authorization code Sign in with Apple returns beside the
  /// token. The server exchanges it for Apple's refresh token, so that
  /// deleting the account can revoke the grant. Optional.
  final String? authorizationCode;

  /// The name the provider returned (Sign in with Apple: only on the first
  /// authorization). The server uses it only when it creates the account.
  final String? givenName;

  /// See [givenName].
  final String? familyName;

  const NativeCredential({
    required this.idToken,
    this.authorizationCode,
    this.givenName,
    this.familyName,
  });

  /// The body of `POST /oauth/{provider}/native` with the [rawNonce]: the
  /// optional fields only when they hold something.
  Map<String, String> toRequestBody(String rawNonce) => {
        'idToken': idToken,
        'nonce': rawNonce,
        if (authorizationCode case final code? when code.isNotEmpty)
          'authorizationCode': code,
        if (givenName case final name? when name.trim().isNotEmpty)
          'givenName': name.trim(),
        if (familyName case final name? when name.trim().isNotEmpty)
          'familyName': name.trim(),
      };

  /// Leaves the token and the code out.
  @override
  String toString() => 'NativeCredential(idToken: <${idToken.length} chars>, '
      'authorizationCode: ${authorizationCode == null ? 'none' : '<set>'})';
}

/// Why a [NativeIdentityProvider] returned no credential.
enum NativeSignInFailureKind {
  /// The person closed the provider's sheet or popup.
  cancelled,

  /// This provider cannot sign in here: the platform has no SDK for it, the
  /// app did not configure it for this platform, or no UI can be shown.
  unavailable,

  /// The provider's SDK failed (configuration, network, a missing token).
  failed,
}

/// Thrown by a [NativeIdentityProvider] when it returns no credential.
///
/// `AuthClient.signInWithNativeProvider` turns it into a [kind]-typed
/// result; it never reaches the caller.
class NativeSignInException implements Exception {
  final NativeSignInFailureKind kind;

  /// A human-readable reason.
  final String message;

  /// A machine-readable code, for example `google_sign_in.clientConfigurationError`.
  final String? code;

  const NativeSignInException(this.kind, this.message, {this.code});

  /// The person cancelled.
  const NativeSignInException.cancelled([String message = 'Sign-in cancelled'])
      : this(NativeSignInFailureKind.cancelled, message,
            code: 'NATIVE_SIGN_IN_CANCELLED');

  /// Not available on this platform or configuration.
  const NativeSignInException.unavailable(String message, {String? code})
      : this(NativeSignInFailureKind.unavailable, message,
            code: code ?? 'NATIVE_SIGN_IN_UNAVAILABLE');

  /// The provider's SDK failed.
  const NativeSignInException.failed(String message, {String? code})
      : this(NativeSignInFailureKind.failed, message, code: code);

  @override
  String toString() =>
      'NativeSignInException(${kind.name}, $message, code: $code)';
}

/// A provider SDK the app signs the person in with before it exchanges the
/// id token with the server (`AuthClient.signInWithNativeProvider`).
///
/// The Flutter adapters for Google Sign-In and Sign in with Apple live in the
/// companion package `awesome_flutter_auth_native_signin`, so this package
/// stays pure Dart. A provider may be any other OpenID Connect SDK whose id
/// token the server is configured to accept.
abstract interface class NativeIdentityProvider {
  /// The provider's name on the server: the `{provider}` of
  /// `POST $apiPrefix/oauth/{provider}/native` (`google`, `apple`).
  String get name;

  /// Signs the person in with the provider's SDK, giving it [hashedNonce] as
  /// the nonce, and returns the credential.
  ///
  /// Throws a [NativeSignInException] when there is no credential, including
  /// when the person cancels.
  Future<NativeCredential> obtainCredential({required String hashedNonce});
}
