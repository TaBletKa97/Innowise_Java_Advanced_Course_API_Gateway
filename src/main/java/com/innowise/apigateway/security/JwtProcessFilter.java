package com.innowise.apigateway.security;

import com.innowise.apigateway.external.AuthWebClient;
import lombok.RequiredArgsConstructor;
import lombok.extern.log4j.Log4j2;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.util.List;

@Component
@Log4j2
@RequiredArgsConstructor
public class JwtProcessFilter implements WebFilter {

    private final AuthWebClient webClient;

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        final String bearer = "Bearer ";

        String authorization = exchange.getRequest().getHeaders().getFirst("Authorization");
        log.debug("Filtering request with authorization: {}", authorization);

        if (authorization != null && authorization.startsWith(bearer)) {
            String token = authorization.substring(bearer.length());

            return webClient.validateToken(token)
                    .flatMap(map -> {
                        Authentication auth = new UsernamePasswordAuthenticationToken(
                                map.get("user_id"),
                                null,
                                List.of(new SimpleGrantedAuthority(map.get("role")))
                        );

                        log.debug("Created a user with auth: {}", auth);

                        return chain.filter(exchange)
                                .contextWrite(ReactiveSecurityContextHolder
                                        .withAuthentication(auth));
                    })
                    .onErrorResume(e -> {
                        log.error(e.getMessage(), e);
                        exchange.getResponse().setRawStatusCode(
                                Integer.parseInt(e.getMessage().substring(0, 3)));
                        byte[] msg = "Token is invalid or was expired."
                                .getBytes(StandardCharsets.UTF_8);

                        DataBuffer wrap = exchange.getResponse()
                                .bufferFactory().wrap(msg);

                        return exchange.getResponse().writeWith(Mono.just(wrap));
                    });
        }
        return chain.filter(exchange);
    }
}
