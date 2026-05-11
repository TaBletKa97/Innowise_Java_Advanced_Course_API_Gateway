package com.innowise.apigateway.gatefilters;

import lombok.extern.log4j.Log4j2;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.factory.AbstractGatewayFilterFactory;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.stereotype.Component;

@Component
@Log4j2
public class ClaimsHeadersGatewayFilterFactory
        extends AbstractGatewayFilterFactory<Object> {

    private static final String USER_ID = "user_id";
    private static final String ROLE = "role";

    @Override
    public GatewayFilter apply(Object config) {

        return (exchange, chain) ->
                ReactiveSecurityContextHolder.getContext()
                        .map(SecurityContext::getAuthentication)
                        .flatMap(auth -> {
                            String id = auth.getName();
                            String role = auth.getAuthorities().stream()
                                    .findFirst()
                                    .map(Object::toString)
                                    .orElse(null);

                            ServerHttpRequest request = exchange.getRequest()
                                    .mutate()
                                    .header(USER_ID, id)
                                    .header(ROLE, role)
                                    .build();

                            log.debug("Adding headers for request: " +
                                    "user_id '{}', role '{}' ", id, role);

                            return chain.filter(exchange.mutate().request(request).build());
                        });
    }
}
