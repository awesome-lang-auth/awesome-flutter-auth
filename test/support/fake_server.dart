import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_testing;

import 'package:awesome_flutter_auth/src/auth_events.dart';
import 'package:awesome_flutter_auth/src/auth_options.dart';
import 'package:awesome_flutter_auth/src/http/auth_http_client.dart';
import 'package:awesome_flutter_auth/src/http/token_storage.dart';
import 'package:awesome_flutter_auth/src/platform/base_auth_client.dart';
import 'package:awesome_flutter_auth/src/platform/native_auth_client.dart';

/// A scripted auth server for the tests that drive a whole flow: every
/// request is recorded, and [handler] answers it.
class FakeServer {
  FakeServer(this.handler);

  final Future<http.Response> Function(http.Request request) handler;

  /// Every request received, in order.
  final List<http.Request> requests = [];

  late final http.Client client = http_testing.MockClient((request) async {
    requests.add(request);
    return handler(request);
  });

  /// The requests sent to [path] (the URL path, e.g. `/auth/refresh`).
  List<http.Request> to(String path) =>
      requests.where((r) => r.url.path == path).toList();

  /// The JSON body of [request], or `null` when it has none.
  static Map<String, dynamic>? bodyOf(http.Request request) {
    if (request.body.isEmpty) return null;
    final decoded = jsonDecode(request.body);
    return decoded is Map<String, dynamic> ? decoded : null;
  }
}

http.Response jsonResp(int statusCode, [Object? body]) => http.Response(
      body == null ? '' : jsonEncode(body),
      statusCode,
      headers: {'content-type': 'application/json'},
    );

const testUser = {
  'sub': 'user-123',
  'email': 'test@example.com',
  'isEmailVerified': true,
  'firstName': 'Test',
  'lastName': 'User',
};

/// Builds the client under test in one of the two delivery modes.
typedef ClientFactory = BaseAuthClient Function(FakeServer server);

/// Cookie-mode client like `WebAuthClient` (which needs a browser).
class CookieAuthClient extends BaseAuthClient {
  CookieAuthClient(super.options, super.httpClient);

  @override
  Stream<String> getToolsStream() => const Stream.empty();
}

const _prefix = 'https://api.example.com/auth';

const _options = AuthOptions(
  apiPrefix: _prefix,
  headless: true,
  initializeOnStartup: false,
);

/// Native (bearer) and cookie clients, keyed by a label for the test names.
final Map<String, ClientFactory> clientModes = {
  'native': (server) {
    final storage = InMemoryTokenStorage();
    return NativeAuthClient(
      _options,
      AuthHttpClient(
        inner: server.client,
        apiPrefix: _prefix,
        bearerProvider: storage.readAccessToken,
        bearerSetter: storage.writeAccessToken,
      ),
      storage,
    );
  },
  'cookie': (server) => CookieAuthClient(
        _options,
        AuthHttpClient(inner: server.client, apiPrefix: _prefix),
      ),
};

/// Collects the events of [client] until the test ends.
List<AuthEvent> recordEvents(BaseAuthClient client) {
  final events = <AuthEvent>[];
  client.events.listen(events.add);
  return events;
}

/// Lets the broadcast events queued so far reach their listeners.
Future<void> settle() => Future<void>.delayed(Duration.zero);
