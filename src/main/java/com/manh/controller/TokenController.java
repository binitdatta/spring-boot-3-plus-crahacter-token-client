package com.manh.controller;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.HttpStatusCodeException;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Enumeration;

@RestController
public class TokenController {

    private final RestTemplate restTemplate;
    private final String tokenEndpoint;
    private final String clientId;
    private final String clientSecret;
    private final String clientSecretPlus;

    public TokenController(RestTemplate restTemplate,
                           @Value("${keycloak.token-uri}") String tokenEndpoint,
                           @Value("${keycloak.client-id}") String clientId,
                           @Value("${keycloak.client-secret}") String clientSecret,
                           @Value("${keycloak.client-secret-plus}") String clientSecretPlus) {
        this.restTemplate = restTemplate;
        this.tokenEndpoint = tokenEndpoint;
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.clientSecretPlus = clientSecretPlus;
    }

    /**
     * Mirror endpoint: you call POST /oauth/token with body + Authorization: Basic ...
     */
    @PostMapping("/oauth/token")
    public ResponseEntity<String> mirrorTokenEndpoint(@RequestBody(required = false) String body,
                                                      HttpServletRequest request,
                                                      HttpServletResponse response) {

        // Build target URI from configured Keycloak token endpoint + original query string (if any)
        UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(tokenEndpoint);
        String queryString = request.getQueryString();
        if (queryString != null && !queryString.isBlank()) {
            builder.query(queryString);
        }
        URI uri = builder.build(true).toUri();   // true = don't re-encode

        HttpHeaders headers = new HttpHeaders();

        // Copy all incoming headers except those we don't want to forward directly
        Enumeration<String> headerNames = request.getHeaderNames();
        while (headerNames.hasMoreElements()) {
            String headerName = headerNames.nextElement();
            if (headerName.equalsIgnoreCase(HttpHeaders.HOST)
                    || headerName.equalsIgnoreCase(HttpHeaders.CONTENT_LENGTH)
                    || headerName.equalsIgnoreCase("origin")) {
                continue;
            }
            headers.set(headerName, request.getHeader(headerName));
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
}
