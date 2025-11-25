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
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Enumeration;

@RestController
public class TokenPlusController {

    Logger logger  = LoggerFactory.getLogger("TokenPlusController");

    private final RestTemplate restTemplate;
    private final String tokenEndpoint;

    public TokenPlusController(RestTemplate restTemplate,
                               @Value("${keycloak.token-uri}") String tokenEndpoint) {
        this.restTemplate = restTemplate;
        this.tokenEndpoint = tokenEndpoint;
    }

    /**
     * POST /oauth/token/plus
     *
     * - Expects application/x-www-form-urlencoded body (grant_type, username, password, etc.)
     * - Expects Authorization: Basic base64(clientId:secretWith+)
     * - Rewrites Basic secret: '+' -> '%2B' before forwarding to Keycloak
     */
    @PostMapping("/oauth/token/plus")
    public ResponseEntity<String> mirrorTokenWithPlusFix(@RequestBody(required = false) String body,
                                                         HttpServletRequest request) {

        // Build target URI (preserve query string if present)
        UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(tokenEndpoint);
        String queryString = request.getQueryString();
        if (queryString != null && !queryString.isBlank()) {
            builder.query(queryString);
        }
        URI uri = builder.build(true).toUri();  // true = don't re-encode

        HttpHeaders headers = new HttpHeaders();

        // Copy incoming headers, fixing Basic Auth and skipping ones we don't want to forward
        Enumeration<String> headerNames = request.getHeaderNames();
        while (headerNames.hasMoreElements()) {
            String headerName = headerNames.nextElement();

            if (headerName.equalsIgnoreCase(HttpHeaders.HOST)
                    || headerName.equalsIgnoreCase(HttpHeaders.CONTENT_LENGTH)
                    || headerName.equalsIgnoreCase("origin")) {
                continue;
            }

            if (headerName.equalsIgnoreCase(HttpHeaders.AUTHORIZATION)) {
                String auth = request.getHeader(headerName);
                if (auth != null && auth.toLowerCase().startsWith("basic ")) {
                    logger.info("Basic Auth Value : "+auth);
                    String fixedAuth = fixBasicAuthPlus(auth);
                    headers.set(HttpHeaders.AUTHORIZATION, fixedAuth);
                    continue;
                }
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

    /**
     * Fix '+' in the client secret portion of a Basic header by replacing '+' with '%2B'.
     *
     * Input header:  "Basic base64(clientId:secretWith+)"
     * Output header: "Basic base64(clientId:secretWith%2B)"
     */
    private String fixBasicAuthPlus(String authHeader) {
        String base64 = authHeader.substring("Basic".length()).trim();
        String decoded = new String(Base64.getDecoder().decode(base64), StandardCharsets.UTF_8);

        String[] parts = decoded.split(":", 2);
        if (parts.length != 2) {
            // malformed header, just return original
            return authHeader;
        }

        String cid = parts[0];
        String secret = parts[1];

        // Encode '+' as '%2B' so that Keycloak's decoding ends up with a literal '+'
        String fixedSecret = secret.replace("+", "%2B");
        logger.info("fixedSecret " + fixedSecret);
        String reencoded = Base64.getEncoder()
                .encodeToString((cid + ":" + fixedSecret).getBytes(StandardCharsets.UTF_8));
        logger.info("Basic " + reencoded);
        return "Basic " + reencoded;
    }
}

