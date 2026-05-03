@preconcurrency import Foundation
import Testing

@testable import MCP

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

#if swift(>=6.1) && !os(Linux)

    @Suite("OAuthClientRegistrar", .serialized)
    struct OAuthClientRegistrarTests {

        let registrar = OAuthClientRegistrar(urlValidator: OAuthURLValidator())
        let registrationEndpoint = URL(string: "https://auth.example.com/register")!

        func makeASMetadata(registrationEndpoint: URL? = nil) -> OAuthAuthorizationServerMetadata {
            OAuthAuthorizationServerMetadata(
                issuer: URL(string: "https://auth.example.com"),
                authorizationEndpoint: URL(string: "https://auth.example.com/authorize"),
                tokenEndpoint: URL(string: "https://auth.example.com/token"),
                registrationEndpoint: registrationEndpoint,
                codeChallengeMethodsSupported: ["S256"],
                tokenEndpointAuthMethodsSupported: nil,
                clientIDMetadataDocumentSupported: nil
            )
        }

        func makeConfig(
            authentication: OAuthConfiguration.TokenEndpointAuthentication = .none(clientID: "")
        ) -> OAuthConfiguration {
            OAuthConfiguration(authentication: authentication)
        }

        func successRegistrationBody(clientID: String = "registered-client") throws -> Data {
            let dict: [String: Any] = ["client_id": clientID]
            return try JSONSerialization.data(withJSONObject: dict)
        }

        // MARK: - Skip Conditions

        @Test("Returns nil when authentication is not .none")
        func testRegisterReturnsNilForNonNoneAuth() async throws {
            let config = makeConfig(
                authentication: .clientSecretBasic(clientID: "id", clientSecret: "secret"))
            let (session, _) = makeIsolatedSession()
            let result = try await registrar.register(
                configuration: config,
                asMetadata: makeASMetadata(),
                requestedScope: nil,
                session: session
            )
            #expect(result == nil)
        }

        @Test("Returns nil when no registration endpoint and no CIMD")
        func testRegisterReturnsNilWithoutRegistrationEndpoint() async throws {
            let config = makeConfig(authentication: .none(clientID: "plain-client-id"))
            let (session, _) = makeIsolatedSession()
            let result = try await registrar.register(
                configuration: config,
                asMetadata: makeASMetadata(registrationEndpoint: nil),
                requestedScope: nil,
                session: session
            )
            #expect(result == nil)
        }

        // MARK: - CIMD Errors

        @Test("Throws when clientID is HTTPS URL with path but server does not support CIMD")
        func testRegisterThrowsCIMDNotSupported() async throws {
            let config = makeConfig(
                authentication: .none(clientID: "https://client.example.com/metadata.json"))
            let asMetadata = OAuthAuthorizationServerMetadata(
                issuer: nil, authorizationEndpoint: nil, tokenEndpoint: nil,
                registrationEndpoint: nil, codeChallengeMethodsSupported: nil,
                tokenEndpointAuthMethodsSupported: nil, clientIDMetadataDocumentSupported: false
            )
            let (session, _) = makeIsolatedSession()

            await #expect(throws: OAuthAuthorizationError.self) {
                try await registrar.register(
                    configuration: config,
                    asMetadata: asMetadata,
                    requestedScope: nil,
                    session: session
                )
            }
        }

        // MARK: - Successful Registration

        @Test("Returns registration response and updated authentication on success")
        func testRegisterSucceeds() async throws {
            let body = try JSONSerialization.data(withJSONObject: [
                "client_id": "registered-client",
                "client_secret": "registered-secret",
            ])
            let (session, key) = makeIsolatedSession()
            await IsolatedMockURLProtocol.setHandler(key: key) { _ in
                let response = HTTPURLResponse(
                    url: self.registrationEndpoint, statusCode: 201,
                    httpVersion: nil, headerFields: nil)!
                return (response, body)
            }

            let config = makeConfig(authentication: .none(clientID: ""))
            let result = try await registrar.register(
                configuration: config,
                asMetadata: makeASMetadata(registrationEndpoint: registrationEndpoint),
                requestedScope: nil,
                session: session
            )

            let resultValue = try #require(result)
            let expected = OAuthConfiguration.TokenEndpointAuthentication.clientSecretBasic(
                clientID: "registered-client",
                clientSecret: "registered-secret"
            )
            #expect(resultValue.updatedAuthentication == expected)
        }

        @Test("Authorization code registration requests refresh_token when the server supports it")
        func testAuthorizationCodeRegistrationRequestsRefreshGrantWhenSupported() async throws {
            let body = try successRegistrationBody()
            let (session, key) = makeIsolatedSession()
            actor RequestCapture {
                var value: URLRequest?
                func set(_ request: URLRequest) { value = request }
            }
            let capture = RequestCapture()
            await IsolatedMockURLProtocol.setHandler(key: key) { request in
                await capture.set(request)
                let response = HTTPURLResponse(
                    url: self.registrationEndpoint,
                    statusCode: 201,
                    httpVersion: nil,
                    headerFields: nil
                )!
                return (response, body)
            }

            let config = OAuthConfiguration(
                grantType: .authorizationCode,
                authentication: .none(clientID: ""),
                authorizationRedirectURI: URL(string: "http://127.0.0.1:55842/callback")!
            )
            _ = try await registrar.register(
                configuration: config,
                asMetadata: OAuthAuthorizationServerMetadata(
                    issuer: URL(string: "https://auth.example.com"),
                    authorizationEndpoint: URL(string: "https://auth.example.com/authorize"),
                    tokenEndpoint: URL(string: "https://auth.example.com/token"),
                    registrationEndpoint: registrationEndpoint,
                    grantTypesSupported: ["authorization_code", "refresh_token"],
                    codeChallengeMethodsSupported: ["S256"],
                    tokenEndpointAuthMethodsSupported: nil,
                    clientIDMetadataDocumentSupported: nil
                ),
                requestedScope: "https://www.fastmail.com/dev/mcp offline_access",
                session: session
            )

            let capturedRequest = try #require(await capture.value)
            let capturedBody: Data = {
                if let data = capturedRequest.httpBody {
                    return data
                }
                guard let stream = capturedRequest.httpBodyStream else {
                    return Data()
                }
                stream.open()
                defer { stream.close() }
                var data = Data()
                let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: 4096)
                defer { buffer.deallocate() }
                while stream.hasBytesAvailable {
                    let count = stream.read(buffer, maxLength: 4096)
                    guard count > 0 else { break }
                    data.append(buffer, count: count)
                }
                return data
            }()
            let payload = try #require(
                JSONSerialization.jsonObject(with: capturedBody) as? [String: Any]
            )
            let grantTypes = try #require(payload["grant_types"] as? [String])
            let scope = try #require(payload["scope"] as? String)

            #expect(grantTypes == ["authorization_code", "refresh_token"])
            #expect(scope == "https://www.fastmail.com/dev/mcp offline_access")
        }

        @Test("Throws on 4xx registration response")
        func testRegisterThrowsOn4xx() async throws {
            let errorBody = try JSONSerialization.data(
                withJSONObject: ["error": "invalid_client_metadata"])
            let (session, key) = makeIsolatedSession()
            await IsolatedMockURLProtocol.setHandler(key: key) { _ in
                let response = HTTPURLResponse(
                    url: self.registrationEndpoint, statusCode: 400,
                    httpVersion: nil, headerFields: nil)!
                return (response, errorBody)
            }

            let config = makeConfig(authentication: .none(clientID: ""))
            await #expect(throws: OAuthAuthorizationError.self) {
                try await registrar.register(
                    configuration: config,
                    asMetadata: makeASMetadata(registrationEndpoint: registrationEndpoint),
                    requestedScope: nil,
                    session: session
                )
            }
        }

        @Test("Throws tokenRequestFailed on non-2xx non-4xx response")
        func testRegisterThrowsOn5xx() async throws {
            let (session, key) = makeIsolatedSession()
            await IsolatedMockURLProtocol.setHandler(key: key) { _ in
                let response = HTTPURLResponse(
                    url: self.registrationEndpoint, statusCode: 503,
                    httpVersion: nil, headerFields: nil)!
                return (response, Data())
            }

            let config = makeConfig(authentication: .none(clientID: ""))
            let error = await #expect(throws: OAuthAuthorizationError.self) {
                try await registrar.register(
                    configuration: config,
                    asMetadata: makeASMetadata(registrationEndpoint: registrationEndpoint),
                    requestedScope: nil,
                    session: session
                )
            }
            guard case .tokenRequestFailed(let statusCode, let oauthError) = error else {
                Issue.record("Expected tokenRequestFailed, got \(String(describing: error))")
                return
            }
            #expect(statusCode == 503)
            #expect(oauthError == nil)
        }

        // MARK: - updatedAuthentication helper

        @Test("updatedAuthentication updates client ID and secret for basic auth")
        func testUpdatedAuthenticationBasic() {
            let registration = OAuthClientRegistrationResponse(
                clientID: "new-id", clientSecret: "new-secret",
                tokenEndpointAuthMethod: nil, clientSecretExpiresAt: nil
            )
            let result = OAuthClientRegistrar.updatedAuthentication(
                from: registration,
                current: .clientSecretBasic(clientID: "old-id", clientSecret: "old-secret")
            )
            let expected = OAuthConfiguration.TokenEndpointAuthentication.clientSecretBasic(clientID: "new-id", clientSecret: "new-secret")
            #expect(result == expected)
        }

        @Test("updatedAuthentication falls back to existing secret when not returned")
        func testUpdatedAuthenticationFallsBackToCurrentSecret() {
            let registration = OAuthClientRegistrationResponse(
                clientID: "new-id", clientSecret: nil,
                tokenEndpointAuthMethod: nil, clientSecretExpiresAt: nil
            )
            let result = OAuthClientRegistrar.updatedAuthentication(
                from: registration,
                current: .clientSecretBasic(clientID: "old-id", clientSecret: "kept-secret")
            )
            let expected = OAuthConfiguration.TokenEndpointAuthentication.clientSecretBasic(clientID: "new-id", clientSecret: "kept-secret")
            #expect(result == expected)
        }

        @Test("updatedAuthentication promotes public clients to secret auth when registration issues a secret")
        func testUpdatedAuthenticationPromotesPublicClientWhenSecretIssued() {
            let registration = OAuthClientRegistrationResponse(
                clientID: "new-id",
                clientSecret: "issued-secret",
                tokenEndpointAuthMethod: nil,
                clientSecretExpiresAt: nil
            )
            let result = OAuthClientRegistrar.updatedAuthentication(
                from: registration,
                current: .none(clientID: "")
            )

            let expected = OAuthConfiguration.TokenEndpointAuthentication.clientSecretBasic(
                clientID: "new-id",
                clientSecret: "issued-secret"
            )
            #expect(result == expected)
        }
    }

#endif
