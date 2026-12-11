// A1: the native refresh token is kept in TokenStorage, so a session survives
// an app restart once the access token has expired.
import 'package:test/test.dart';

import 'package:awesome_flutter_auth/src/auth_client.dart';
import 'package:awesome_flutter_auth/src/auth_options.dart';
import 'package:awesome_flutter_auth/src/http/token_storage.dart';
import 'package:awesome_flutter_auth/src/platform/native_auth_client.dart'
    show createAuthClient;

import 'support/fake_server.dart';

const _prefix = 'https://api.example.com/auth';

AuthClient _client(TokenStorage storage, FakeServer server) =>
    createAuthClient(
      AuthOptions(
        apiPrefix: _prefix,
        headless: true,
        initializeOnStartup: false,
        tokenStorage: storage,
      ),
      httpClient: server.client,
    );

/// The server of the first app process: the login issues a1/r1.
FakeServer _firstRun() => FakeServer((request) async {
      switch (request.url.path) {
        case '/auth/login':
          return jsonResp(200, {
            'success': true,
            'accessToken': 'a1',
            'refreshToken': 'r1',
          });
        case '/auth/me':
          return request.headers['Authorization'] == 'Bearer a1'
              ? jsonResp(200, testUser)
              : jsonResp(401, {'error': 'Unauthorized'});
      }
      return jsonResp(404);
    });

/// The server after the restart: a1 has expired, r1 refreshes to a2/r2.
FakeServer _afterRestart() => FakeServer((request) async {
      switch (request.url.path) {
        case '/auth/me':
          return request.headers['Authorization'] == 'Bearer a2'
              ? jsonResp(200, testUser)
              : jsonResp(401, {'error': 'Token expired'});
        case '/auth/refresh':
          final body = FakeServer.bodyOf(request);
          return body?['refreshToken'] == 'r1'
              ? jsonResp(200, {'accessToken': 'a2', 'refreshToken': 'r2'})
              : jsonResp(401, {'error': 'Invalid refresh token'});
        case '/auth/logout':
          return jsonResp(200, {'success': true});
      }
      return jsonResp(404);
    });

void main() {
  group('A1: refresh token persistence (native)', () {
    test('login writes the refresh token to TokenStorage', () async {
      final storage = InMemoryTokenStorage();
      final client = _client(storage, _firstRun());

      final result = await client.login('test@example.com', 'pw');

      expect(result.success, isTrue);
      expect(await storage.readAccessToken(), 'a1');
      expect(await storage.readRefreshToken(), 'r1');
    });

    test('a refresh token survives an app restart', () async {
      // The storage outlives the process, as a secure storage does.
      final storage = InMemoryTokenStorage();
      await _client(storage, _firstRun()).login('test@example.com', 'pw');

      // A new process: a new client on the same storage, the access token
      // has expired meanwhile.
      final server = _afterRestart();
      final restarted = _client(storage, server);

      final user = await restarted.checkSession();

      expect(user, isNotNull);
      expect(user!.email, 'test@example.com');
      final refreshes = server.to('/auth/refresh');
      expect(refreshes, hasLength(1));
      expect(FakeServer.bodyOf(refreshes.single), {'refreshToken': 'r1'});
      expect(refreshes.single.headers['X-Auth-Strategy'], 'bearer');
    });

    test('a rotated refresh token is written back to TokenStorage', () async {
      final storage = InMemoryTokenStorage();
      await _client(storage, _firstRun()).login('test@example.com', 'pw');

      await _client(storage, _afterRestart()).checkSession();

      expect(await storage.readAccessToken(), 'a2');
      expect(await storage.readRefreshToken(), 'r2');
    });

    test('logout after a restart sends the stored refresh token and clears it',
        () async {
      final storage = InMemoryTokenStorage();
      await _client(storage, _firstRun()).login('test@example.com', 'pw');

      final server = _afterRestart();
      await _client(storage, server).logout();

      final logouts = server.to('/auth/logout');
      expect(logouts, hasLength(1));
      expect(FakeServer.bodyOf(logouts.single), {'refreshToken': 'r1'});
      expect(await storage.readAccessToken(), isNull);
      expect(await storage.readRefreshToken(), isNull);
    });

    test('a failed refresh after a restart clears the stored tokens', () async {
      final storage = InMemoryTokenStorage();
      await storage.writeAccessToken('stale');
      await storage.writeRefreshToken('revoked');
      final server = _afterRestart();
      final client = _client(storage, server);

      final user = await client.checkSession();

      expect(user, isNull);
      expect(server.to('/auth/refresh'), hasLength(1));
      expect(await storage.readAccessToken(), isNull);
      expect(await storage.readRefreshToken(), isNull);
    });
  });
}
