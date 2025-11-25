package com.manh.controller;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.HttpStatusCodeException;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Enumeration;

@RestController
public class TokenSpecialController {

    private static final Logger logger = LoggerFactory.getLogger("TokenSpecialController");

    private final RestTemplate restTemplate;
    private final String tokenEndpoint;

    public TokenSpecialController(RestTemplate restTemplate,
                                  @Value("${keycloak.token-uri}") String tokenEndpoint) {
        this.restTemplate = restTemplate;
        this.tokenEndpoint = tokenEndpoint;
    }

    /**
     * POST /oauth/token/special
     *
     * You send Basic: base64(clientId:rawSecretWithSpecialChars)
     * This controller:
     *   1. Decodes Basic header
     *   2. URL-encodes ONLY the secret portion
     *   3. Rebuilds Basic header with encoded secret
     *   4. Calls Keycloak using fixed Basic authentication
     */
    @PostMapping("/oauth/token/special")
    public ResponseEntity<String> mirrorTokenWithEncodedSecret(
            @RequestBody(required = false) String body,
            HttpServletRequest request) {

        // Build Keycloak URL (preserving query params)
        UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(tokenEndpoint);
        if (request.getQueryString() != null) {
            builder.query(request.getQueryString());
        }
        URI uri = builder.build(true).toUri();

        HttpHeaders headers = new HttpHeaders();

        Enumeration<String> headerNames = request.getHeaderNames();
        while (headerNames.hasMoreElements()) {
            String name = headerNames.nextElement();

            if (name.equalsIgnoreCase(HttpHeaders.HOST)
                    || name.equalsIgnoreCase(HttpHeaders.CONTENT_LENGTH)
                    || name.equalsIgnoreCase("origin")) {
                continue; // don't forward these
            }

            if (name.equalsIgnoreCase(HttpHeaders.AUTHORIZATION)) {
                String originalAuth = request.getHeader(name);
                headers.set(HttpHeaders.AUTHORIZATION, fixBasicAuth(originalAuth));
                continue;
            }

            headers.set(name, request.getHeader(name));
        }

        HttpEntity<String> httpEntity = new HttpEntity<>(body, headers);

        try {
            return restTemplate.exchange(uri, HttpMethod.POST, httpEntity, String.class);
        } catch (HttpStatusCodeException e) {
            return ResponseEntity.status(e.getStatusCode())
                    .headers(e.getResponseHeaders())
                    .body(e.getResponseBodyAsString());
        }
    }

    /**
     * Decodes Basic Auth, URL-encodes the secret, and re-encodes Basic.
     */
    private String fixBasicAuth(String authHeader) {
        if (authHeader == null || !authHeader.startsWith("Basic ")) {
            return authHeader;
        }

        String b64 = authHeader.substring(6).trim();
        String decoded = new String(java.util.Base64.getDecoder().decode(b64), StandardCharsets.UTF_8);

        // Split into clientId : secret
        String[] parts = decoded.split(":", 2);
        if (parts.length != 2) {
            return authHeader;
        }

        String clientId = parts[0];
        String originalSecret = parts[1];

        logger.info("Original incoming raw secret: {}", originalSecret);

        // URL-encode the secret
        String encodedSecret = URLEncoder.encode(originalSecret, StandardCharsets.UTF_8);

        logger.info("URL-encoded secret for BasicAuth: {}", encodedSecret);

        String rebuilt = clientId + ":" + encodedSecret;

        String finalBase64 = java.util.Base64.getEncoder()
                .encodeToString(rebuilt.getBytes(StandardCharsets.UTF_8));

        return "Basic " + finalBase64;
    }

}
