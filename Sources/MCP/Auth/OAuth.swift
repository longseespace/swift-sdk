import Foundation
import Logging

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

#if canImport(Security)
    import Security
#endif

#if canImport(CryptoKit)
    import CryptoKit
#endif

/// A token returned by an authorization server.
public struct OAuthToken: Codable, Hashable, Sendable {
    public let accessToken: String
    public let refreshToken: String?
    public let expiresAt: Date?

    public init(accessToken: String, refreshToken: String? = nil, expiresAt: Date? = nil) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
    }

    public func isExpired(leeway seconds: TimeInterval) -> Bool {
        guard let expiresAt else { return false }
        return expiresAt.addingTimeInterval(-seconds) <= Date()
    }
}

/// Handles presenting the authorization URL to the user and returning the redirect URL.
public protocol OAuthUserAgent: Sendable {
    func authorize(url: URL, redirectURI: URL) async throws -> URL
}

/// Persists tokens between runs.
public protocol OAuthTokenStore: Sendable {
    func loadToken(for resource: URL) async throws -> OAuthToken?
    func saveToken(_ token: OAuthToken, for resource: URL) async throws
    func clearToken(for resource: URL) async throws
}

/// In-memory token store useful for tests and ephemeral clients.
public struct InMemoryOAuthTokenStore: OAuthTokenStore {
    private actor Storage {
        var tokens: [URL: OAuthToken] = [:]

        func load(resource: URL) -> OAuthToken? { tokens[resource] }
        func save(token: OAuthToken, resource: URL) { tokens[resource] = token }
        func clear(resource: URL) { tokens.removeValue(forKey: resource) }
    }

    private let storage = Storage()

    public init() {}

    public func loadToken(for resource: URL) async throws -> OAuthToken? {
        await storage.load(resource: resource)
    }

    public func saveToken(_ token: OAuthToken, for resource: URL) async throws {
        await storage.save(token: token, resource: resource)
    }

    public func clearToken(for resource: URL) async throws {
        await storage.clear(resource: resource)
    }
}

/// Configuration for OAuth handling in the MCP client.
public struct OAuthConfiguration: Sendable {
    public var clientID: String?
    public var clientSecret: String?
    public var redirectURI: URL
    public var scopes: [String]
    public var clientName: String
    public var allowDynamicRegistration: Bool
    public var additionalAuthorizationParameters: [String: String]
    public var additionalTokenParameters: [String: String]
    public var additionalRegistrationParameters: [String: String]
    public var clockSkewLeeway: TimeInterval
    public var tokenStore: OAuthTokenStore
    public var userAgent: OAuthUserAgent
    public var selectAuthorizationServer: (@Sendable ([URL]) -> URL)?
    public var resourceMetadataOverride: URL?

    public init(
        clientID: String? = nil,
        clientSecret: String? = nil,
        redirectURI: URL,
        scopes: [String] = [],
        clientName: String = "MCP Swift Client",
        allowDynamicRegistration: Bool = true,
        additionalAuthorizationParameters: [String: String] = [:],
        additionalTokenParameters: [String: String] = [:],
        additionalRegistrationParameters: [String: String] = [:],
        clockSkewLeeway: TimeInterval = 60,
        tokenStore: OAuthTokenStore = InMemoryOAuthTokenStore(),
        userAgent: OAuthUserAgent,
        selectAuthorizationServer: (@Sendable ([URL]) -> URL)? = nil,
        resourceMetadataOverride: URL? = nil
    ) {
        self.clientID = clientID
        self.clientSecret = clientSecret
        self.redirectURI = redirectURI
        self.scopes = scopes
        self.clientName = clientName
        self.allowDynamicRegistration = allowDynamicRegistration
        self.additionalAuthorizationParameters = additionalAuthorizationParameters
        self.additionalTokenParameters = additionalTokenParameters
        self.additionalRegistrationParameters = additionalRegistrationParameters
        self.clockSkewLeeway = clockSkewLeeway
        self.tokenStore = tokenStore
        self.userAgent = userAgent
        self.selectAuthorizationServer = selectAuthorizationServer
        self.resourceMetadataOverride = resourceMetadataOverride
    }
}

struct ProtectedResourceMetadata: Decodable {
    let authorization_servers: [URL]?
    let resource: URL?
    let scopes_supported: [String]?
    let scopes_provided: [String]?
    let bearer_methods_supported: [String]?

    init(
        authorization_servers: [URL]?,
        resource: URL?,
        scopes_supported: [String]?,
        scopes_provided: [String]? = nil,
        bearer_methods_supported: [String]?
    ) {
        self.authorization_servers = authorization_servers
        self.resource = resource
        self.scopes_supported = scopes_supported
        self.scopes_provided = scopes_provided
        self.bearer_methods_supported = bearer_methods_supported
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        authorization_servers = try container.decodeIfPresent([URL].self, forKey: .authorization_servers)
        resource = try container.decodeIfPresent(URL.self, forKey: .resource)
        // Some servers use scopes_provided instead of scopes_supported
        let scopesSupported = try container.decodeIfPresent([String].self, forKey: .scopes_supported)
        let scopesProvided = try container.decodeIfPresent([String].self, forKey: .scopes_provided)
        scopes_supported = scopesSupported ?? scopesProvided
        scopes_provided = scopesProvided
        bearer_methods_supported = try container.decodeIfPresent([String].self, forKey: .bearer_methods_supported)
    }

    private enum CodingKeys: String, CodingKey {
        case authorization_servers
        case resource
        case scopes_supported
        case scopes_provided
        case bearer_methods_supported
    }
}

struct AuthorizationServerMetadata: Decodable {
    let issuer: URL?
    let authorization_endpoint: URL
    let token_endpoint: URL
    let registration_endpoint: URL?
    let code_challenge_methods_supported: [String]?
    let grant_types_supported: [String]?
    let response_types_supported: [String]?
    let scopes_supported: [String]?
}

private struct ClientRegistrationRequest: Encodable {
    let application_type: String?
    let redirect_uris: [URL]
    let response_types: [String]
    let grant_types: [String]
    let token_endpoint_auth_method: String
    let client_name: String
    let scope: String?

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(application_type, forKey: .application_type)
        try container.encode(redirect_uris, forKey: .redirect_uris)
        try container.encode(response_types, forKey: .response_types)
        try container.encode(grant_types, forKey: .grant_types)
        try container.encode(token_endpoint_auth_method, forKey: .token_endpoint_auth_method)
        try container.encode(client_name, forKey: .client_name)
        try container.encodeIfPresent(scope, forKey: .scope)
    }

    private enum CodingKeys: String, CodingKey {
        case application_type
        case redirect_uris
        case response_types
        case grant_types
        case token_endpoint_auth_method
        case client_name
        case scope
    }
}

private struct ClientRegistrationResponse: Decodable {
    let client_id: String
    let client_secret: String?
}

private struct TokenResponse: Decodable {
    let access_token: String
    let token_type: String
    let expires_in: Int?
    let refresh_token: String?
}

enum OAuthClientError: Error {
    case unsupportedPKCEMethod
    case missingClient
    case authorizationFailed
    case invalidRedirect
    case missingAuthorizationServer
    case invalidTokenResponse
    case httpError(status: Int, body: String?)
}

/// Handles OAuth discovery, registration, token acquisition, and refresh.
public actor OAuthClient {
    private let configuration: OAuthConfiguration
    private let session: URLSession
    private let logger: Logger

    private var cachedProtectedResourceMetadata: ProtectedResourceMetadata?
    private var cachedAuthorizationServerMetadata: AuthorizationServerMetadata?
    private var cachedClientCredentials: (id: String, secret: String?)?
    private var cachedToken: OAuthToken?
    private var resourceMetadataOverride: URL?

    private let decoder = JSONDecoder()
    private let encoder = JSONEncoder()

    public init(
        configuration: OAuthConfiguration,
        session: URLSession = .shared,
        logger: Logger
    ) {
        self.configuration = configuration
        self.session = session
        self.logger = logger
        resourceMetadataOverride = configuration.resourceMetadataOverride
    }

    public func token(for resource: URL) async throws -> OAuthToken {
        if let cached = cachedToken, !cached.isExpired(leeway: configuration.clockSkewLeeway) {
            return cached
        }

        if let stored = try await configuration.tokenStore.loadToken(for: resource),
           !stored.isExpired(leeway: configuration.clockSkewLeeway)
        {
            cachedToken = stored
            return stored
        }

        return try await acquireFreshToken(for: resource)
    }

    public func handleUnauthorized(
        wwwAuthenticateHeader: String?,
        resource: URL
    ) async throws {
        if let header = wwwAuthenticateHeader,
           let newMetadataURL = WWWAuthenticateParser.metadataURL(from: header)
        {
            resourceMetadataOverride = newMetadataURL
            logger.debug("Resource metadata override discovered", metadata: [
                "url": "\(newMetadataURL)",
            ])
        }

        // Try refresh first if we have a refresh token
        if let stored = try await configuration.tokenStore.loadToken(for: resource),
           let refreshTokenValue = stored.refreshToken {
            do {
                let protectedMetadata = try await fetchProtectedResourceMetadata(for: resource)
                let authorizationServerURL = try selectAuthorizationServer(from: protectedMetadata)
                let asMetadata = try await fetchAuthorizationServerMetadata(from: authorizationServerURL)
                let client = try await resolveClientCredentials(authorizationServerMetadata: asMetadata)

                if let refreshed = try await refreshToken(
                    refreshToken: refreshTokenValue,
                    client: client,
                    authMetadata: asMetadata,
                    resource: resource
                ) {
                    logger.debug("Token refreshed successfully after 401")
                    cachedToken = refreshed
                    try await configuration.tokenStore.saveToken(refreshed, for: resource)
                    return  // Success - token refreshed, retry will happen
                }
            } catch {
                logger.debug("Token refresh failed after 401: \(error.localizedDescription)")
            }
        }

        // Refresh failed or no refresh token - clear everything for full re-auth
        cachedProtectedResourceMetadata = nil
        cachedAuthorizationServerMetadata = nil
        cachedClientCredentials = nil
        cachedToken = nil
        try await configuration.tokenStore.clearToken(for: resource)
    }

    private func acquireFreshToken(for resource: URL) async throws -> OAuthToken {
        let protectedMetadata = try await fetchProtectedResourceMetadata(for: resource)
        let authorizationServerURL = try selectAuthorizationServer(from: protectedMetadata)
        let asMetadata = try await fetchAuthorizationServerMetadata(from: authorizationServerURL)
        let client = try await resolveClientCredentials(
            authorizationServerMetadata: asMetadata
        )
        let scopes = effectiveScopes()

        // Attempt refresh if possible before full auth flow
        if let stored = try await configuration.tokenStore.loadToken(for: resource),
           let refresh = stored.refreshToken,
           stored.isExpired(leeway: configuration.clockSkewLeeway)
        {
            if let refreshed = try await refreshToken(
                refreshToken: refresh,
                client: client,
                authMetadata: asMetadata,
                resource: resource
            ) {
                cachedToken = refreshed
                try await configuration.tokenStore.saveToken(refreshed, for: resource)
                return refreshed
            }
        }

        let authorizationCodeResult = try await performAuthorizationCodeFlow(
            authMetadata: asMetadata,
            client: client,
            resource: resource,
            scopes: scopes
        )

        let token = try await exchangeToken(
            code: authorizationCodeResult.code,
            codeVerifier: authorizationCodeResult.codeVerifier,
            authMetadata: asMetadata,
            client: client,
            resource: resource
        )

        cachedToken = token
        try await configuration.tokenStore.saveToken(token, for: resource)
        return token
    }

    private func fetchProtectedResourceMetadata(for resource: URL) async throws
        -> ProtectedResourceMetadata
    {
        if let cached = cachedProtectedResourceMetadata {
            return cached
        }

        let metadataURL =
            resourceMetadataOverride
                ?? Self.defaultProtectedResourceMetadataURL(for: resource)

        logger.debug("Fetching protected resource metadata", metadata: ["url": "\(metadataURL)"])

        var request = URLRequest(url: metadataURL)
        request.httpMethod = "GET"
        let (data, response) = try await session.data(for: request)

        guard let http = response as? HTTPURLResponse else {
            throw OAuthClientError.httpError(status: -1, body: nil)
        }

        // Older spec (2025-03-26) does not expose protected resource metadata.
        // If the endpoint is missing, fall back to using the authorization base URL
        // derived from the resource.
        if http.statusCode == 404 {
            let fallbackServers = Self.fallbackAuthorizationServers(for: resource)
            let fallback = ProtectedResourceMetadata(
                authorization_servers: fallbackServers,
                resource: resource,
                scopes_supported: nil,
                bearer_methods_supported: nil
            )
            cachedProtectedResourceMetadata = fallback
            return fallback
        }

        guard (200 ..< 300).contains(http.statusCode) else {
            let body = String(data: data, encoding: .utf8)
            throw OAuthClientError.httpError(status: http.statusCode, body: body)
        }

        let metadata: ProtectedResourceMetadata
        do {
            metadata = try decoder.decode(ProtectedResourceMetadata.self, from: data)
        } catch {
            throw OAuthClientError.httpError(
                status: http.statusCode,
                body: String(data: data, encoding: .utf8)
            )
        }

        let servers = metadata.authorization_servers ?? Self.fallbackAuthorizationServers(for: resource)
        guard !servers.isEmpty else {
            throw OAuthClientError.missingAuthorizationServer
        }

        let normalized = ProtectedResourceMetadata(
            authorization_servers: servers,
            resource: metadata.resource ?? resource,
            scopes_supported: metadata.scopes_supported,
            bearer_methods_supported: metadata.bearer_methods_supported
        )

        cachedProtectedResourceMetadata = normalized
        return normalized
    }

    private func fetchAuthorizationServerMetadata(from url: URL) async throws
        -> AuthorizationServerMetadata
    {
        if let cached = cachedAuthorizationServerMetadata {
            return cached
        }

        let metadataURL = Self.authorizationServerMetadataURL(from: url)
        logger.debug("Fetching authorization server metadata", metadata: ["url": "\(metadataURL)"])
        var request = URLRequest(url: metadataURL)
        request.httpMethod = "GET"
        let (data, response) = try await session.data(for: request)

        guard let http = response as? HTTPURLResponse else {
            throw OAuthClientError.httpError(status: -1, body: nil)
        }

        if http.statusCode == 404 {
            // Try root .well-known URL if path-based URL failed
            // Some providers (like Prisma) incorrectly put the authorization endpoint path
            // in authorization_servers instead of just the base URL
            if url.path != "" && url.path != "/",
               let baseURL = Self.authorizationBaseURL(for: url) {
                let rootMetadataURL = Self.authorizationServerMetadataURL(from: baseURL)
                logger.debug("Path-based .well-known failed, trying root", metadata: ["url": "\(rootMetadataURL)"])
                var rootRequest = URLRequest(url: rootMetadataURL)
                rootRequest.httpMethod = "GET"
                if let (rootData, rootResponse) = try? await session.data(for: rootRequest),
                   let rootHttp = rootResponse as? HTTPURLResponse,
                   (200..<300).contains(rootHttp.statusCode),
                   let metadata = try? decoder.decode(AuthorizationServerMetadata.self, from: rootData) {
                    cachedAuthorizationServerMetadata = metadata
                    return metadata
                }
            }

            // Final fallback: use default endpoints under the authorization base.
            let fallback = Self.fallbackAuthorizationServerMetadata(base: url)
            cachedAuthorizationServerMetadata = fallback
            return fallback
        }

        guard (200 ..< 300).contains(http.statusCode) else {
            let body = String(data: data, encoding: .utf8)
            throw OAuthClientError.httpError(status: http.statusCode, body: body)
        }

        let metadata = try decoder.decode(AuthorizationServerMetadata.self, from: data)
        cachedAuthorizationServerMetadata = metadata
        return metadata
    }

    private func resolveClientCredentials(
        authorizationServerMetadata: AuthorizationServerMetadata
    ) async throws -> (id: String, secret: String?) {
        if let cached = cachedClientCredentials {
            return cached
        }

        if let id = configuration.clientID {
            let creds = (id: id, secret: configuration.clientSecret)
            cachedClientCredentials = creds
            return creds
        }

        guard configuration.allowDynamicRegistration,
              let registrationEndpoint = authorizationServerMetadata.registration_endpoint
        else {
            throw OAuthClientError.missingClient
        }

        let scopes = effectiveScopes()

        let registration = ClientRegistrationRequest(
            application_type: nil, // omit to maximize compatibility (some servers reject it)
            redirect_uris: [configuration.redirectURI],
            response_types: ["code"],
            grant_types: ["authorization_code", "refresh_token"],
            token_endpoint_auth_method: "none",
            client_name: configuration.clientName,
            scope: scopes.isEmpty ? nil : scopes.joined(separator: " ")
        )

        var request = URLRequest(url: registrationEndpoint)
        request.httpMethod = "POST"
        request.addValue("application/json", forHTTPHeaderField: "Content-Type")
        var payload = try encoder.encode(registration)

        if !configuration.additionalRegistrationParameters.isEmpty,
           let extra = try? JSONSerialization.data(
               withJSONObject: configuration.additionalRegistrationParameters, options: []
           )
        {
            if var json = try? JSONSerialization.jsonObject(with: payload, options: []) as? [
                String: Any
            ],
                let extraJson = try? JSONSerialization.jsonObject(
                    with: extra, options: []
                ) as? [String: Any]
            {
                extraJson.forEach { json[$0] = $1 }
                payload = try JSONSerialization.data(withJSONObject: json, options: [])
            }
        }

        request.httpBody = payload

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw OAuthClientError.httpError(status: -1, body: nil)
        }

        guard (200 ..< 300).contains(http.statusCode) else {
            let body = String(data: data, encoding: .utf8)
            throw OAuthClientError.httpError(status: http.statusCode, body: body)
        }

        let decoded = try decoder.decode(ClientRegistrationResponse.self, from: data)
        let creds = (id: decoded.client_id, secret: decoded.client_secret)
        cachedClientCredentials = creds
        return creds
    }

    private func performAuthorizationCodeFlow(
        authMetadata: AuthorizationServerMetadata,
        client: (id: String, secret: String?),
        resource: URL,
        scopes: [String]
    ) async throws -> (code: String, codeVerifier: String) {
        guard authMetadata.code_challenge_methods_supported?.contains("S256") ?? true else {
            throw OAuthClientError.unsupportedPKCEMethod
        }

        let state = UUID().uuidString
        let pkce = try PKCE()

        var components = URLComponents(url: authMetadata.authorization_endpoint, resolvingAgainstBaseURL: false)
        var items: [URLQueryItem] = [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: client.id),
            URLQueryItem(name: "redirect_uri", value: configuration.redirectURI.absoluteString),
            URLQueryItem(name: "code_challenge", value: pkce.challenge),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "resource", value: resource.absoluteString),
        ]

        if !scopes.isEmpty {
            items.append(
                URLQueryItem(name: "scope", value: scopes.joined(separator: " ")))
        }

        for (key, value) in configuration.additionalAuthorizationParameters {
            items.append(URLQueryItem(name: key, value: value))
        }

        components?.queryItems = items

        guard let authorizationURL = components?.url else {
            throw OAuthClientError.authorizationFailed
        }

        logger.debug("Starting authorization code flow", metadata: ["url": "\(authorizationURL)"])
        let redirect = try await configuration.userAgent.authorize(
            url: authorizationURL,
            redirectURI: configuration.redirectURI
        )

        guard let redirectComponents = URLComponents(url: redirect, resolvingAgainstBaseURL: false)
        else {
            throw OAuthClientError.invalidRedirect
        }

        let queryItems = redirectComponents.queryItems ?? []
        let code = queryItems.first(where: { $0.name == "code" })?.value
        let returnedState = queryItems.first(where: { $0.name == "state" })?.value

        guard let code, returnedState == state else {
            throw OAuthClientError.authorizationFailed
        }

        return (code, pkce.verifier)
    }

    private func exchangeToken(
        code: String,
        codeVerifier: String,
        authMetadata: AuthorizationServerMetadata,
        client: (id: String, secret: String?),
        resource: URL
    ) async throws -> OAuthToken {
        var request = URLRequest(url: authMetadata.token_endpoint)
        request.httpMethod = "POST"
        request.addValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")

        var body: [String: String] = [
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": configuration.redirectURI.absoluteString,
            "client_id": client.id,
            "code_verifier": codeVerifier,
            "resource": resource.absoluteString,
        ]

        if let secret = client.secret {
            body["client_secret"] = secret
        }

        for (key, value) in configuration.additionalTokenParameters {
            body[key] = value
        }

        request.httpBody = Self.formURLEncoded(body: body).data(using: .utf8)

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw OAuthClientError.httpError(status: -1, body: nil)
        }

        guard (200 ..< 300).contains(http.statusCode) else {
            let bodyString = String(data: data, encoding: .utf8)
            throw OAuthClientError.httpError(status: http.statusCode, body: bodyString)
        }

        let decoded = try decoder.decode(TokenResponse.self, from: data)
        return Self.makeToken(from: decoded)
    }

    private func refreshToken(
        refreshToken: String,
        client: (id: String, secret: String?),
        authMetadata: AuthorizationServerMetadata,
        resource: URL
    ) async throws -> OAuthToken? {
        var request = URLRequest(url: authMetadata.token_endpoint)
        request.httpMethod = "POST"
        request.addValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")

        var body: [String: String] = [
            "grant_type": "refresh_token",
            "refresh_token": refreshToken,
            "client_id": client.id,
            "resource": resource.absoluteString,
        ]
        if let secret = client.secret {
            body["client_secret"] = secret
        }
        for (key, value) in configuration.additionalTokenParameters {
            body[key] = value
        }

        request.httpBody = Self.formURLEncoded(body: body).data(using: .utf8)

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw OAuthClientError.httpError(status: -1, body: nil)
        }

        guard (200 ..< 300).contains(http.statusCode) else {
            return nil
        }

        let decoded = try decoder.decode(TokenResponse.self, from: data)
        return Self.makeToken(from: decoded)
    }

    private func selectAuthorizationServer(from metadata: ProtectedResourceMetadata) throws -> URL {
        guard let servers = metadata.authorization_servers, !servers.isEmpty else {
            throw OAuthClientError.missingAuthorizationServer
        }

        if let selector = configuration.selectAuthorizationServer {
            return selector(servers)
        }
        return servers[0]
    }

    private static func makeToken(from response: TokenResponse) -> OAuthToken {
        let expiresAt: Date?
        // Treat expires_in <= 0 as "never expires" (same as nil)
        // Some providers like Gwiz return expires_in: 0 to indicate no expiration
        if let expiresIn = response.expires_in, expiresIn > 0 {
            expiresAt = Date().addingTimeInterval(TimeInterval(expiresIn))
        } else {
            expiresAt = nil
        }

        return OAuthToken(
            accessToken: response.access_token,
            refreshToken: response.refresh_token,
            expiresAt: expiresAt
        )
    }

    private static func formURLEncoded(body: [String: String]) -> String {
        body
            .map {
                let key = $0.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? ""
                let value = $1.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? ""
                return "\(key)=\(value)"
            }
            .joined(separator: "&")
    }

    private static func defaultProtectedResourceMetadataURL(for resource: URL) -> URL {
        var components = URLComponents()
        components.scheme = resource.scheme
        components.host = resource.host
        components.port = resource.port
        components.path = "/.well-known/oauth-protected-resource"
        return components.url ?? resource
    }

    private static func authorizationServerMetadataURL(from url: URL) -> URL {
        // If URL is already a .well-known URI, use as-is
        if url.path.contains("/.well-known/") {
            return url
        }

        // Per RFC 8414, the .well-known URL is constructed as:
        // {scheme}://{host}/.well-known/oauth-authorization-server{path}
        var components = URLComponents()
        components.scheme = url.scheme
        components.host = url.host
        components.port = url.port
        let originalPath = url.path.isEmpty ? "" : url.path
        components.path = "/.well-known/oauth-authorization-server" + originalPath
        return components.url ?? url
    }

    private static func fallbackAuthorizationServers(for resource: URL) -> [URL] {
        guard let base = authorizationBaseURL(for: resource) else { return [] }
        return [base]
    }

    private static func authorizationBaseURL(for resource: URL) -> URL? {
        var components = URLComponents()
        components.scheme = resource.scheme
        components.host = resource.host
        components.port = resource.port
        components.path = ""
        return components.url
    }

    private static func fallbackAuthorizationServerMetadata(base: URL) -> AuthorizationServerMetadata {
        var components = URLComponents(url: base, resolvingAgainstBaseURL: false)
        let basePath = components?.path ?? ""

        components?.path = basePath + "/authorize"
        let authEndpoint = components?.url ?? base

        components?.path = basePath + "/token"
        let tokenEndpoint = components?.url ?? base

        components?.path = basePath + "/register"
        let registrationEndpoint = components?.url

        return AuthorizationServerMetadata(
            issuer: base,
            authorization_endpoint: authEndpoint,
            token_endpoint: tokenEndpoint,
            registration_endpoint: registrationEndpoint,
            code_challenge_methods_supported: ["S256"],
            grant_types_supported: ["authorization_code", "refresh_token"],
            response_types_supported: ["code"],
            scopes_supported: nil
        )
    }

    private func effectiveScopes() -> [String] {
        if !configuration.scopes.isEmpty {
            return configuration.scopes
        }
        if let scopes = cachedProtectedResourceMetadata?.scopes_supported, !scopes.isEmpty {
            return scopes
        }
        if let scopes = cachedAuthorizationServerMetadata?.scopes_supported, !scopes.isEmpty {
            return scopes
        }
        return []
    }
}

enum WWWAuthenticateParser {
    static func metadataURL(from header: String) -> URL? {
        let params = parse(header: header)
        if let resourceMetadata = params["resource_metadata"],
           let url = URL(string: resourceMetadata)
        {
            return url
        }
        if let resource = params["resource"], let url = URL(string: resource) {
            return url
        }
        if let asURI = params["as_uri"], let url = URL(string: asURI) {
            return url
        }
        return nil
    }

    private static func parse(header: String) -> [String: String] {
        // Very small parser: split after auth scheme
        guard let firstSpace = header.firstIndex(of: " ") else { return [:] }
        let rest = header[header.index(after: firstSpace)...]

        var result: [String: String] = [:]

        for segment in rest.split(separator: ",") {
            let parts = segment.split(separator: "=", maxSplits: 1).map {
                $0.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            guard parts.count == 2 else { continue }
            let key = parts[0].lowercased()
            var value = parts[1]
            if value.hasPrefix("\""), value.hasSuffix("\"") {
                value = String(value.dropFirst().dropLast())
            }
            result[key] = value
        }

        return result
    }
}

private struct PKCE {
    let verifier: String
    let challenge: String

    init() throws {
        let entropy = Self.randomData(length: 32)
        let verifierString = entropy.base64URLEncodedString()
        verifier = verifierString

        // RFC7636: code_challenge = BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))
        let verifierBytes = Data(verifierString.utf8)
        challenge = try Self.sha256(verifierBytes).base64URLEncodedString()
    }

    private static func randomData(length: Int) -> Data {
        #if canImport(Security)
            var bytes = [UInt8](repeating: 0, count: length)
            _ = SecRandomCopyBytes(kSecRandomDefault, length, &bytes)
            return Data(bytes)
        #else
            // Fallback to standard random generator when Security is unavailable.
            let bytes = (0 ..< length).map { _ in UInt8.random(in: 0 ... UInt8.max) }
            return Data(bytes)
        #endif
    }

    private static func sha256(_ data: Data) throws -> Data {
        #if canImport(CryptoKit)
            let digest = SHA256.hash(data: data)
            return Data(digest)
        #else
            throw OAuthClientError.unsupportedPKCEMethod
        #endif
    }
}

private extension Data {
    func base64URLEncodedString() -> String {
        return base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
