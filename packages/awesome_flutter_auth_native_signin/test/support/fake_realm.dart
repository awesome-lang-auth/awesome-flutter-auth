import 'dart:convert';

import 'package:awesome_flutter_auth/awesome_flutter_auth.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_testing;

/// An unsigned id token with the claims a provider would write. The client
/// never verifies it: the server does, so fixed test values are enough and no
/// key is involved.
String fakeIdToken({
  required String iss,
  required String aud,
  required String sub,
  required String nonce,
  String? email,
}) {
  String segment(Map<String, Object?> json) =>
      base64Url.encode(utf8.encode(jsonEncode(json))).replaceAll('=', '');
  return [
    segment({'alg': 'RS256', 'kid': 'test-key', 'typ': 'JWT'}),
    segment({
      'iss': iss,
      'aud': aud,
      'sub': sub,
      'nonce': nonce,
      'iat': 1765700000,
      'exp': 1765703600,
      if (email != null) 'email': email,
      if (email != null) 'email_verified': true,
    }),
    base64Url.encode(utf8.encode('test-signature')).replaceAll('=', ''),
  ].join('.');
}

Map<String, Object?>? _claims(String token) {
  final parts = token.split('.');
  if (parts.length != 3) return null;
  try {
    final decoded =
        jsonDecode(utf8.decode(base64Url.decode(base64Url.normalize(parts[1]))));
    return decoded is Map<String, Object?> ? decoded : null;
  } catch (_) {
    return null;
  }
}

/// A realm like awesome-go-auth's `POST /auth/oauth/{provider}/native`: it
/// accepts a token of a known issuer and audience whose `nonce` claim is the
/// SHA-256 of the raw nonce in the body, spends each token once, and answers
/// a bearer pair; `GET /auth/me` answers the signed-in account.
class FakeRealm {
  FakeRealm({this.onAccepted});

  static const prefix = 'https://realm.test/auth';

  /// Accepted (issuer, audience) per provider.
  static const accepted = {
    'google': ('https://accounts.google.com', 'web-client.apps.example'),
    'apple': ('https://appleid.apple.com', 'com.example.capsule'),
  };

  /// Replaces the session answer of an accepted token (a 2FA challenge, a
  /// conflict).
  final http.Response Function(String provider, Map<String, Object?> claims)?
      onAccepted;

  final List<http.Request> requests = [];
  final Set<String> _spent = {};
  Map<String, Object?>? _signedIn;

  late final http.Client client = http_testing.MockClient((request) async {
    requests.add(request);
    return _handle(request);
  });

  /// The bodies of the native sign-in requests, in order.
  List<Map<String, Object?>> get nativeBodies => requests
      .where((r) => r.url.path.endsWith('/native'))
      .map((r) => jsonDecode(r.body) as Map<String, Object?>)
      .toList();

  /// A native client against this realm, as an app builds it.
  AuthClient authClient() => AuthClient(
        const AuthOptions(
          apiPrefix: prefix,
          headless: true,
          initializeOnStartup: false,
        ),
        httpClient: client,
      );

  http.Response _handle(http.Request request) {
    final segments = request.url.pathSegments;
    if (request.method == 'POST' &&
        segments.length == 4 &&
        segments[1] == 'oauth' &&
        segments[3] == 'native') {
      final provider = segments[2];
      final body = jsonDecode(request.body) as Map<String, Object?>;
      final idToken = body['idToken'];
      final rawNonce = body['nonce'];
      final claims = idToken is String ? _claims(idToken) : null;
      final terms = accepted[provider];
      if (terms == null) {
        return _json(404, {
          'error': 'OAuth provider not configured',
          'code': 'OAUTH_NOT_CONFIGURED',
        });
      }
      if (claims == null ||
          claims['iss'] != terms.$1 ||
          claims['aud'] != terms.$2) {
        return _json(401, {
          'error': 'Invalid or expired ID token',
          'code': 'OAUTH_ID_TOKEN_INVALID',
        });
      }
      if (rawNonce is! String ||
          claims['nonce'] != NativeSignInNonce.hash(rawNonce)) {
        return _json(401, {
          'error': 'ID token nonce does not match',
          'code': 'OAUTH_NONCE_MISMATCH',
        });
      }
      if (!_spent.add(idToken as String)) {
        return _json(401, {
          'error': 'ID token has already been used',
          'code': 'OAUTH_ID_TOKEN_REPLAYED',
        });
      }
      final custom = onAccepted?.call(provider, claims);
      if (custom != null) return custom;
      _signedIn = claims;
      return _json(200, {
        'success': true,
        'accessToken': 'access-${claims['sub']}',
        'refreshToken': 'refresh-${claims['sub']}',
      });
    }
    if (request.method == 'GET' && request.url.path == '/auth/me') {
      final account = _signedIn;
      if (account == null ||
          request.headers['authorization'] != 'Bearer access-${account['sub']}') {
        return _json(401, {'error': 'No access token provided'});
      }
      return _json(200, {
        'sub': 'user-${account['sub']}',
        'email': account['email'] ?? 'someone@example.com',
        'isEmailVerified': true,
      });
    }
    return _json(401, {'error': 'Unauthorized'});
  }

  static http.Response _json(int status, Object body) => http.Response(
        jsonEncode(body),
        status,
        headers: {'content-type': 'application/json'},
      );
}
