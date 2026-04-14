package com.innowise.apigateway;

import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import com.innowise.apigateway.external.AuthWebClient;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import reactor.core.publisher.Mono;

import java.nio.charset.Charset;
import java.util.Map;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.when;

@SpringBootTest
@WireMockTest
@AutoConfigureWebTestClient
class InnowiseJavaAdvancedCourseApiGatewayApplicationTests {

    private final String validToken = "validToken";

    @RegisterExtension
    static WireMockExtension wireMock = WireMockExtension.newInstance()
            .options(wireMockConfig().dynamicPort().dynamicPort().templatingEnabled(true))
            .build();

    @DynamicPropertySource
    public static void setUpMockBaseUrl(DynamicPropertyRegistry registry) {
        registry.add("services-url.user", wireMock::baseUrl);
    }

    @MockitoBean
    AuthWebClient webClient;

    @Autowired
    private WebTestClient webTestClient;

    @Test
    void ClaimsHeadersGatewayFilterFactory_AddsHeaders() {
        //Arrange
        var claims = Map.of("user_id", "1", "role", "ADMIN");
        when(webClient.validateToken(validToken)).thenReturn(Mono.just(claims));
        wireMock.stubFor(WireMock.get("/users")
                .withHeader("role", containing("ADMIN"))
                .willReturn(aResponse()
                        .withHeader("Content-Type", MediaType.APPLICATION_JSON_VALUE)
                        .withBody("{\"role\": \"{{request.headers.role}}\", " +
                                "\"user_id\": \"{{request.headers.user_id}}\"}")
                        .withTransformers("response-template"))
        );

        //Act & Assert
        webTestClient.get()
                .uri("/users")
                .header("Authorization", "Bearer " + validToken)
                .exchange()
                .expectBody(new ParameterizedTypeReference<Map<String, String>>() {})
                .consumeWith(response -> {
                    Map<String, String> responseBody = response.getResponseBody();
                    assertThat(responseBody).containsEntry("role","ADMIN");
                    assertThat(responseBody).containsEntry("user_id","1");
                });
    }

    @Test
    void PathIdHiderGatewayFilterFactory_ReplaceMeInPath() {
        //Arrange
        var claims = Map.of("user_id", "1", "role", "ADMIN");
        when(webClient.validateToken(validToken)).thenReturn(Mono.just(claims));
        wireMock.stubFor(WireMock.get("/users/1")
                .withHeader("role", containing("ADMIN"))
                .willReturn(aResponse()
                        .withHeader("Content-Type", MediaType.APPLICATION_JSON_VALUE)
                        .withBody("{\"path\": \"{{request.path}}\"}")
                        .withTransformers("response-template"))
        );

        //Act & Assert
        webTestClient.get()
                .uri("/users/me")
                .header("Authorization", "Bearer " + validToken)
                .exchange()
                .expectBody(new ParameterizedTypeReference<Map<String, String>>() {})
                .consumeWith(response -> {
                    Map<String, String> responseBody = response.getResponseBody();
                    assertThat(responseBody.get("path")).endsWith("/users/1");
                });
    }

    @Test
    void JwtProcessFilter_ShouldReturnUnauthorizedStatusAndProperMessage_WhenTokenIsInvalid() {
        //Arrange
        String invalidToken = "invalidToken";
        when(webClient.validateToken(invalidToken)).thenReturn(
                Mono.error(() -> new WebClientResponseException(401, "UNAUTORIZED",
                        null, null, Charset.defaultCharset())));

        //Act & Assert
        webTestClient.get()
                .uri("/users/me")
                .header("Authorization", "Bearer " + invalidToken)
                .exchange()
                .expectStatus().isEqualTo(HttpStatus.UNAUTHORIZED)
                .expectBody(String.class)
                .consumeWith(response -> {
                    String responseBody = response.getResponseBody();
                    assertEquals("Token is invalid or was expired.", responseBody);
                });
    }

    @Test
    void JwtProcessFilter_ShouldReturnUnauthorizedStatus_WhenTokenIsAbsent() {
        //Arrange, act & Assert
        webTestClient.get()
                .uri("/users/me")
                .exchange()
                .expectStatus().isEqualTo(HttpStatus.UNAUTHORIZED);
    }

}
