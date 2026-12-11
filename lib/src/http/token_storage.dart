/// Interface for persisting Bearer access and refresh tokens on native platforms.
///
/// The client writes both tokens on every login and refresh, and reads the
/// refresh token back when it has none in memory (after an app restart), so a
/// persistent implementation keeps the user signed in for as long as the
/// refresh token lives. The refresh token is a long-lived credential: keep it
/// in the platform's secure storage (Keychain, Android Keystore, e.g. through
/// `flutter_secure_storage`), never in plain preferences.
///
/// The default implementation ([InMemoryTokenStorage]) keeps tokens only in
/// memory. Provide a custom implementation if you need persistence across app
/// restarts.
abstract class TokenStorage {
  /// Reads the stored access token, or `null` if none is stored.
  Future<String?> readAccessToken();

  /// Persists the given access [token].
  Future<void> writeAccessToken(String token);

  /// Reads the stored refresh token, or `null` if none is stored.
  Future<String?> readRefreshToken();

  /// Persists the given refresh [token].
  Future<void> writeRefreshToken(String token);

  /// Clears all stored tokens.
  Future<void> clear();
}

/// A simple in-memory [TokenStorage] implementation.
///
/// Tokens are lost when the app process ends. Use a custom implementation
/// backed by secure storage if persistence between restarts is required.
class InMemoryTokenStorage implements TokenStorage {
  String? _accessToken;
  String? _refreshToken;

  @override
  Future<String?> readAccessToken() async => _accessToken;

  @override
  Future<void> writeAccessToken(String token) async {
    _accessToken = token;
  }

  @override
  Future<String?> readRefreshToken() async => _refreshToken;

  @override
  Future<void> writeRefreshToken(String token) async {
    _refreshToken = token;
  }

  @override
  Future<void> clear() async {
    _accessToken = null;
    _refreshToken = null;
  }
}
