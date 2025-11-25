package com.manh.controller;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.*;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestTemplate;

import java.nio.charset.StandardCharsets;

@RestController
@RequestMapping("/auth")
public class PasswordGrantController {

    private final RestTemplate restTemplate;
    private final String tokenEndpoint;
    private final String clientId;
    private final String clientSecret;
    private final String clientSecretPlus;


    public PasswordGrantController(RestTemplate restTemplate,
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
     * Uses application/x-www-form-urlencoded BODY for client_id and client_secret.
     * The '+' in the secret is automatically encoded as %2B.
     */
    @PostMapping("/password/body")
    public ResponseEntity<String> passwordGrantWithBody(@RequestParam String username,
                                                        @RequestParam String password) {
        // form parameters
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "password");
        form.add("username", username);
        form.add("password", password);
        form.add("client_id", clientId);
        form.add("client_secret", clientSecret);  // contains '+', will be encoded correctly

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);

        HttpEntity<MultiValueMap<String, String>> request =
                new HttpEntity<>(form, headers);

        ResponseEntity<String> response =
                restTemplate.postForEntity(tokenEndpoint, request, String.class);

        return ResponseEntity.status(response.getStatusCode())
                .body(response.getBody());
    }


    /**
     * Uses HTTP Basic Auth for client_id and client_secret.
     * Body has grant_type, username, password (and client_id for safety).
     */
    @PostMapping("/password/basic")
    public ResponseEntity<String> passwordGrantWithBasicAuth(@RequestParam String username,
                                                             @RequestParam String password) {

        // form parameters
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "password");
        form.add("username", username);
        form.add("password", password);
        // Including client_id in body is allowed and sometimes expected
        form.add("client_id", clientId);

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);

        // Authorization: Basic base64(clientId:clientSecret)
        headers.setBasicAuth(clientId, clientSecretPlus, StandardCharsets.UTF_8);

        HttpEntity<MultiValueMap<String, String>> request =
                new HttpEntity<>(form, headers);

        try {
            ResponseEntity<String> response =
                    restTemplate.postForEntity(tokenEndpoint, request, String.class);

            return ResponseEntity.status(response.getStatusCode())
                    .body(response.getBody());
        } catch (HttpClientErrorException e) {
            // Propagate Keycloak's status instead of 500
            return ResponseEntity.status(e.getStatusCode())
                    .body("Keycloak error: " + e.getStatusCode() +
                            " - " + e.getResponseBodyAsString());
        }
    }
}

